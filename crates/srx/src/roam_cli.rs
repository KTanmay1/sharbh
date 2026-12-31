//! Pi Roam parity CLI/DX commands (`srx roam`, `srx import-roam`) (`FF-247`).

use crate::client::{rpc_call, rpc_call_empty};
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use srx_policy::{scrub_roam_text, validate_public_host_entry, validate_roam_plugin_name};
use srx_proto::{
    CMD_ROAM_CANVAS_OP, CMD_ROAM_DOCS_READ, CMD_ROAM_HANDOFF_RESET, CMD_ROAM_INBOX_LIST,
    CMD_ROAM_INBOX_RESPOND, CMD_ROAM_INVITE_CREATE, CMD_ROAM_INVITE_LIST, CMD_ROAM_INVITE_REVOKE,
    CMD_ROAM_ONBOARDING_SYNC, CMD_ROAM_PLACE_ARCHIVE, CMD_ROAM_PLACE_LIST, CMD_ROAM_PLACE_MOVE,
    CMD_ROAM_PLACE_UPSERT, CMD_ROAM_PLUGIN_APPLY, CMD_ROAM_PLUGIN_LIST, CMD_ROAM_PLUGIN_TOGGLE,
    CMD_ROAM_PRESENCE_SYNC, CMD_ROAM_READ_MARK, CMD_ROAM_ROLE_SET, CMD_ROAM_SEARCH_MESSAGES,
    CMD_ROAM_STEPS_INFO, CMD_ROAM_THING_UPSERT, RoamCanvasOpDto, RoamCanvasOpReq, RoamCanvasTool,
    RoamDocsReq, RoamDocsResp, RoamHandoffResetReq, RoamHandoffResetResp, RoamInboxItemDto,
    RoamInboxRespondReq, RoamInheritMode, RoamInviteCreateReq, RoamInviteDto, RoamInviteListResp,
    RoamInviteRevokeReq, RoamOnboardingDto, RoamPlaceArchiveReq, RoamPlaceArchiveResp,
    RoamPlaceDto, RoamPlaceKind, RoamPlaceListReq, RoamPlaceListResp, RoamPlaceMoveReq,
    RoamPlaceMoveResp, RoamPluginApplyResp, RoamPluginListResp, RoamPluginRowDto,
    RoamPluginToggleReq, RoamPluginToggleResp, RoamPluginVerdict, RoamPresenceSyncReq,
    RoamPresenceSyncResp, RoamReadMarkReq, RoamRequestKind, RoamRole, RoamRoleSetReq,
    RoamRoleSetResp, RoamSearchMessagesReq, RoamSearchMessagesResp, RoamStepsInfoReq,
    RoamStepsInfoResp, RoamThingDto, RoamThingKind, SocketPlane,
};
use std::path::{Path, PathBuf};

/// Arguments for `srx import-roam <path> [--apply] [--json]`.
#[derive(Debug, clap::Args)]
pub struct ImportRoamArgs {
    pub path: PathBuf,
    #[arg(long)]
    pub apply: bool,
    #[arg(long)]
    pub json: bool,
}

/// Subcommands under `srx roam`.
#[derive(Debug, Subcommand)]
pub enum RoamAction {
    /// List local named Sharbh instances.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Print canonical config, data, state, log, cache, and plugin directories.
    Paths {
        #[arg(long)]
        json: bool,
    },
    /// Validate config files and optional `--public-host` DNS-rebinding entries.
    ConfigCheck {
        #[arg(long = "public-host")]
        public_hosts: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show or advance the 12-step Craft Your Sharbh onboarding checklist.
    Onboard {
        #[arg(long)]
        step: Option<u8>,
        #[arg(long)]
        reset: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List, create, move, archive, or restore Places.
    Place {
        #[arg(default_value = "list")]
        op: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        isolated: bool,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        all_things: bool,
        #[arg(long)]
        archived: bool,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Manage Roam plugins (`list`, `info`, `on`, `off`, `apply`, `new`, `validate`).
    Plugin {
        #[arg(default_value = "list")]
        op: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List or read built-in and installed plugin documentation.
    Docs {
        #[arg(long)]
        doc: Option<String>,
        #[arg(long)]
        outline: bool,
        #[arg(long)]
        section: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List, create, redeem, or revoke scoped Invite links.
    Invite {
        #[arg(default_value = "list")]
        op: String,
        #[arg(long)]
        place: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        max_uses: Option<u32>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create or update a Thing inside a Place.
    Thing {
        #[arg(long)]
        place: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "document")]
        kind: String,
        #[arg(long, default_value = "inherit")]
        inherit_mode: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value = "{}")]
        payload: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List, add, or undo collaborative Canvas operations.
    Canvas {
        #[arg(default_value = "list")]
        op: String,
        #[arg(long, default_value = "global")]
        place: String,
        #[arg(long, default_value = "text")]
        tool: String,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect agent Steps and 6-tab Session Info.
    Steps {
        #[arg(long, default_value = "default")]
        session: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List live Presence participants in a session, check in via `--join`, or leave via `--leave`.
    Presence {
        #[arg(long, default_value = "default")]
        session: String,
        #[arg(long)]
        join: Option<String>,
        #[arg(long)]
        leave: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Record a read mark for a session and principal.
    ReadMark {
        #[arg(long, default_value = "default")]
        session: String,
        #[arg(long, default_value = "cli-operator")]
        principal: String,
        #[arg(long)]
        ts: Option<i64>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set a Place role (Admin requires `--receipt`).
    RoleSet {
        place_id: String,
        principal_id: String,
        role: String,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List, create, or respond to Unified Request Inbox items.
    Inbox {
        #[arg(default_value = "list")]
        op: String,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        decision: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        place: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Search committed scrubbed message text across sessions.
    SearchMsg {
        query: String,
        #[arg(long)]
        place: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a transcript-preserving secret-scrubbed Handoff summary.
    Handoff {
        session_id: String,
        summary: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Reload Roam plugins and configuration from srxd.
    Apply {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn parse_role(raw: &str) -> Result<RoamRole, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(RoamRole::None),
        "viewer" => Ok(RoamRole::Viewer),
        "participant" => Ok(RoamRole::Participant),
        "editor" => Ok(RoamRole::Editor),
        "admin" => Ok(RoamRole::Admin),
        other => Err(format!(
            "Invalid role '{other}'; expected none, viewer, participant, editor, or admin."
        )),
    }
}

const MAX_ROAM_IMPORT_BYTES: usize = 1024 * 1024;
const MAX_ROAM_IMPORT_JSON_DEPTH: usize = 32;

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    use std::io::Read as _;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing to read non-regular or symlinked file {}",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("Failed stat {}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "Refusing to read non-regular file {}",
            path.display()
        ));
    }
    if opened_meta.len() > max_bytes as u64 {
        return Err(format!(
            "Refusing to read {} ({} B exceeds {max_bytes} B limit)",
            path.display(),
            opened_meta.len()
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "Refusing to read {} (exceeds {max_bytes} B limit)",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("Invalid UTF-8 in {}: {e}", path.display()))
}

fn check_roam_json_directives(
    val: &serde_json::Value,
    depth: usize,
    blocked: &mut bool,
) -> Result<(), String> {
    if depth > MAX_ROAM_IMPORT_JSON_DEPTH {
        return Err(format!(
            "JSONC nesting depth exceeded {MAX_ROAM_IMPORT_JSON_DEPTH}"
        ));
    }
    match val {
        serde_json::Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            if lower.contains("npm:") || lower.contains("npx:") || lower.contains("bunx:") {
                *blocked = true;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                check_roam_json_directives(item, depth + 1, blocked)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.to_ascii_lowercase().as_str(),
                    "command" | "hooks" | "pretooluse" | "posttooluse" | "shell"
                ) {
                    *blocked = true;
                }
                check_roam_json_directives(v, depth + 1, blocked)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

fn write_roam_import_yaml(target_dir: &Path, out_yaml: &str) -> Result<(), String> {
    use std::io::Write as _;
    match std::fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing to write into non-directory or symlinked {}",
                    target_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(target_dir)
                .map_err(|err| format!("Failed creating {}: {err}", target_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ =
                    std::fs::set_permissions(target_dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        Err(e) => {
            return Err(format!("Failed inspecting {}: {e}", target_dir.display()));
        }
    }
    let target_file = target_dir.join("roam-import.yaml");
    match std::fs::symlink_metadata(&target_file) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular file {}",
                target_file.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("Failed inspecting {}: {e}", target_file.display()));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(crate::audit::unix_o_nofollow())
            .mode(0o600);
    }
    let mut file = opts
        .open(&target_file)
        .map_err(|e| format!("Failed opening {}: {e}", target_file.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("Failed stat {}: {e}", target_file.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "Refusing to write non-regular file {}",
            target_file.display()
        ));
    }
    file.write_all(out_yaml.as_bytes())
        .map_err(|e| format!("Failed writing roam-import.yaml: {e}"))
}

/// Strips JSONC `//` line comments, `/* */` block comments, and trailing commas in pure Rust.
pub fn strip_jsonc(raw: &str) -> String {
    let mut no_comments = String::with_capacity(raw.len());
    let mut in_str = false;
    let mut esc = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_str {
            no_comments.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            no_comments.push(ch);
        } else if ch == '/' && chars.peek() == Some(&'/') {
            for c in chars.by_ref() {
                if c == '\n' {
                    no_comments.push('\n');
                    break;
                }
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            let _ = chars.next();
            let mut prev_star = false;
            for c in chars.by_ref() {
                if prev_star && c == '/' {
                    break;
                }
                prev_star = c == '*';
            }
            no_comments.push(' ');
        } else {
            no_comments.push(ch);
        }
    }
    let mut out = String::with_capacity(no_comments.len());
    let bytes = no_comments.as_bytes();
    in_str = false;
    esc = false;
    for (i, ch) in no_comments.char_indices() {
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            continue;
        }
        if ch == ',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'}' || bytes[j] == b']') {
                continue;
            }
        }
        out.push(ch);
    }
    out
}

/// Executes fail-closed passive `srx import-roam <path>` (dry-run by default).
pub fn cmd_import_roam(path: &Path, apply: bool, use_json: bool) -> Result<(), String> {
    let path_meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting {}: {e}", path.display()))?;
    if path_meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to import from symlinked path {}",
            path.display()
        ));
    }
    let files = ["pi.json", "models.json", "mcp.json", "keybindings.json"];
    let mut imported_files = Vec::new();
    let mut blocked_items = Vec::new();
    let mut secrets_scrubbed = false;
    for name in files {
        let cand = if path_meta.is_file() {
            if path.file_name().and_then(|n| n.to_str()) == Some(name) {
                path.to_path_buf()
            } else {
                continue;
            }
        } else {
            path.join(name)
        };
        match std::fs::symlink_metadata(&cand) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("Failed inspecting {}: {e}", cand.display())),
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(format!(
                    "Refusing to import non-regular or symlinked file {}",
                    cand.display()
                ));
            }
            Ok(_) => {}
        }
        let raw = read_regular_file_bounded(&cand, MAX_ROAM_IMPORT_BYTES)?;
        let (scrubbed, redacted) = scrub_roam_text(&raw);
        if redacted {
            secrets_scrubbed = true;
        }
        let cleaned = strip_jsonc(&scrubbed);
        let parsed: serde_json::Value = serde_json::from_str(&cleaned)
            .map_err(|e| format!("Invalid JSONC in {}: {e}", cand.display()))?;
        let mut blocked =
            scrubbed.to_ascii_lowercase().contains("npm:") || scrubbed.contains("\"command\"");
        check_roam_json_directives(&parsed, 0, &mut blocked)?;
        if blocked {
            blocked_items.push(format!("{name}: blocked executable npm:/hook directive"));
        }
        imported_files.push(name.to_owned());
    }
    let out_yaml = format!(
        "# Passive Pi Roam import generated by `srx import-roam` (hooks and npm: scripts stripped)\n\
imported_files: [{}]\n\
blocked_count: {}\n\
secrets_scrubbed: {}\n\
roam_widgets_sandbox_only: true\n\
roam_a2a_enabled: false\n",
        imported_files.join(", "),
        blocked_items.len(),
        secrets_scrubbed
    );
    if apply {
        let target_dir = if path_meta.is_dir() {
            path.join(".srx")
        } else {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent_meta = std::fs::symlink_metadata(parent)
                .map_err(|e| format!("Failed inspecting {}: {e}", parent.display()))?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing to write under symlinked or non-directory {}",
                    parent.display()
                ));
            }
            parent.join(".srx")
        };
        write_roam_import_yaml(&target_dir, &out_yaml)?;
    }
    let report = serde_json::json!({
        "applied": apply,
        "imported_files": imported_files,
        "blocked_items": blocked_items,
        "secrets_scrubbed": secrets_scrubbed,
        "dry_run": !apply,
    });
    print_or_json(&report, use_json, &out_yaml)?;
    Ok(())
}

fn emit_roam<T: serde::Serialize>(use_json: bool, val: &T, human: &str) -> Result<(), String> {
    let v = serde_json::to_value(val).map_err(|e| e.to_string())?;
    print_or_json(&v, use_json, human)?;
    Ok(())
}

fn format_roam_plugin_info_human(row: &RoamPluginRowDto) -> String {
    let mut lines = vec![format!(
        "{} [{:?} · {:?}]: {}",
        row.name, row.source, row.verdict, row.description
    )];
    if !row.requires.is_empty() {
        lines.push(format!("  requires: {}", row.requires.join(", ")));
    }
    if let Some(reason) = row.reason.as_deref().filter(|r| !r.trim().is_empty()) {
        lines.push(format!("  reason: {reason}"));
    }
    for w in &row.warnings {
        if !w.trim().is_empty() {
            lines.push(format!("  warning: {w}"));
        }
    }
    lines.join("\n")
}

fn format_roam_docs_human(resp: &RoamDocsResp) -> String {
    if !resp.body.is_empty() {
        return resp.body.clone();
    }
    if !resp.headings.is_empty() {
        return resp.headings.join("\n");
    }
    let mut lines = vec![format!("{} documented item(s)", resp.docs.len())];
    for d in &resp.docs {
        lines.push(format!("  {} [{}] — {}", d.id, d.state, d.title));
    }
    lines.join("\n")
}

fn sanitize_roam_slug(raw: &str, max_len: usize) -> String {
    let filtered: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = filtered.trim_matches('-');
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        if ch == '-' {
            if prev_dash {
                continue;
            }
            prev_dash = true;
        } else {
            prev_dash = false;
        }
        if out.len() >= max_len {
            break;
        }
        out.push(ch);
    }
    out.trim_matches('-').to_owned()
}

fn default_roam_place_id(title: Option<&str>) -> String {
    if let Some(t) = title {
        let slug = sanitize_roam_slug(t, 48);
        if !slug.is_empty() {
            return format!("place-{slug}");
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("place-{nanos:x}")
}

fn default_roam_thing_id(place_id: &str, kind: RoamThingKind, title: &str) -> String {
    let p_slug = {
        let s = sanitize_roam_slug(place_id, 32);
        if s.is_empty() { "global".to_owned() } else { s }
    };
    let t_slug = {
        let s = sanitize_roam_slug(title, 48);
        if s.is_empty() { "item".to_owned() } else { s }
    };
    format!("thing-{p_slug}-{}-{t_slug}", kind as u8)
}

fn format_roam_invites_human(invites: &[RoamInviteDto], now_ns: i64) -> String {
    let mut lines = vec![format!("{} invite(s)", invites.len())];
    for inv in invites {
        let badge = if inv.revoked_ns.is_some() {
            " [revoked]"
        } else if now_ns > 0 && inv.expires_ns > 0 && now_ns >= inv.expires_ns {
            " [expired]"
        } else if inv.max_uses > 0 && inv.used_count >= inv.max_uses {
            " [exhausted]"
        } else {
            ""
        };
        lines.push(format!(
            "  {} /r/{} place={} role={:?} uses={}/{}{badge}",
            inv.invite_id, inv.slug, inv.scope_place_id, inv.role, inv.used_count, inv.max_uses
        ));
    }
    lines.join("\n")
}

fn format_roam_search_human(resp: &RoamSearchMessagesResp) -> String {
    let mut lines = vec![format!("{} message hit(s)", resp.hits.len())];
    for h in &resp.hits {
        let (clean, _) = scrub_roam_text(&h.snippet);
        lines.push(format!(
            "  [{}] {}: {}",
            h.session_id, h.sender_label, clean
        ));
    }
    lines.join("\n")
}

/// Dispatches all `srx roam` subcommands.
pub fn cmd_roam(action: RoamAction, global_json: bool) -> Result<(), String> {
    match action {
        RoamAction::List { json } => {
            let sd = default_state_dir();
            let val = serde_json::json!({
                "instances": [{
                    "name": "default",
                    "state_dir": sd.display().to_string(),
                    "port": 3773,
                }]
            });
            emit_roam(
                json || global_json,
                &val,
                &format!("default  port=3773  state={}", sd.display()),
            )
        }
        RoamAction::Paths { json } => {
            let sd = default_state_dir();
            let val = serde_json::json!({
                "state_dir": sd.display().to_string(),
                "config_file": sd.join("antigravity_settings.yaml").display().to_string(),
                "kernel_db": sd.join("srx-kernel.db").display().to_string(),
                "audit_db": sd.join("srx-audit.db").display().to_string(),
                "plugins_dir": sd.join("plugins").display().to_string(),
            });
            let txt = format!(
                "state_dir: {}\nconfig: {}\nkernel_db: {}\naudit_db: {}\nplugins: {}",
                sd.display(),
                sd.join("antigravity_settings.yaml").display(),
                sd.join("srx-kernel.db").display(),
                sd.join("srx-audit.db").display(),
                sd.join("plugins").display()
            );
            emit_roam(json || global_json, &val, &txt)
        }
        RoamAction::ConfigCheck { public_hosts, json } => {
            let mut validated = Vec::new();
            for h in &public_hosts {
                validated.push(validate_public_host_entry(h).map_err(|e| e.to_string())?);
            }
            let val = serde_json::json!({ "ok": true, "public_hosts": validated });
            emit_roam(
                json || global_json,
                &val,
                &format!("OK: {} validated public host(s)", validated.len()),
            )
        }
        RoamAction::Onboard {
            step,
            reset,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let req = if reset {
                RoamOnboardingDto {
                    profile_id: "default".to_owned(),
                    reset: true,
                    ..RoamOnboardingDto::default()
                }
            } else if let Some(s) = step {
                if s >= 12 {
                    return Err(format!("Invalid onboarding step {s}; expected 0..=11."));
                }
                let cur: RoamOnboardingDto = rpc_call(
                    &sd,
                    SocketPlane::Client,
                    CMD_ROAM_ONBOARDING_SYNC,
                    &RoamOnboardingDto {
                        profile_id: "default".to_owned(),
                        ..RoamOnboardingDto::default()
                    },
                )?;
                RoamOnboardingDto {
                    profile_id: "default".to_owned(),
                    completed_mask: cur.completed_mask | (1u32 << s),
                    current_step: (s + 1).min(11),
                    dismissed: cur.dismissed,
                    reset: false,
                    updated_ns: 0,
                }
            } else {
                RoamOnboardingDto {
                    profile_id: "default".to_owned(),
                    ..RoamOnboardingDto::default()
                }
            };
            let resp: RoamOnboardingDto =
                rpc_call(&sd, SocketPlane::Client, CMD_ROAM_ONBOARDING_SYNC, &req)?;
            let done = (resp.completed_mask & 0x0FFF).count_ones();
            emit_roam(
                json || global_json,
                &resp,
                &format!(
                    "Onboarding: {done}/12 steps complete (next step {})",
                    resp.current_step
                ),
            )
        }
        RoamAction::Place {
            op,
            id,
            title,
            parent,
            isolated,
            target,
            dry_run,
            all_things,
            archived,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            match op.as_str() {
                "create" => {
                    let dto = RoamPlaceDto {
                        place_id: id.unwrap_or_else(|| default_roam_place_id(title.as_deref())),
                        parent_id: Some(parent.unwrap_or_else(|| "global".to_owned())),
                        kind: RoamPlaceKind::Project,
                        title: title.unwrap_or_else(|| "Untitled Place".to_owned()),
                        private_flag: false,
                        inherit_things: !isolated,
                        pinned: false,
                        archived: false,
                        updated_ns: 0,
                    };
                    let saved: RoamPlaceDto =
                        rpc_call(&sd, SocketPlane::Client, CMD_ROAM_PLACE_UPSERT, &dto)?;
                    emit_roam(
                        json || global_json,
                        &saved,
                        &format!("Place saved: {} ({})", saved.place_id, saved.title),
                    )?;
                }
                "move" => {
                    let place_id =
                        id.ok_or_else(|| "--id is required for place move".to_owned())?;
                    let target_parent_id =
                        target.ok_or_else(|| "--target is required for place move".to_owned())?;
                    let resp: RoamPlaceMoveResp = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_PLACE_MOVE,
                        &RoamPlaceMoveReq {
                            place_id,
                            target_parent_id,
                            dry_run,
                            is_tv_kiosk: false,
                        },
                    )?;
                    emit_roam(
                        json || global_json,
                        &resp,
                        &format!(
                            "Place {} moved={} subtree={} lost_things={}",
                            resp.place_id,
                            resp.moved,
                            resp.subtree_size,
                            resp.lost_inherited_things.len()
                        ),
                    )?;
                }
                "archive" | "restore" => {
                    let place_id = id.ok_or_else(|| "--id is required".to_owned())?;
                    let restore = op == "restore";
                    let resp: RoamPlaceArchiveResp = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_PLACE_ARCHIVE,
                        &RoamPlaceArchiveReq {
                            place_id,
                            restore,
                            is_tv_kiosk: false,
                        },
                    )?;
                    emit_roam(
                        json || global_json,
                        &resp,
                        &format!(
                            "Place {} archived={} affected={}",
                            resp.place_id, resp.archived, resp.affected_places
                        ),
                    )?;
                }
                "list" => {
                    let resp: RoamPlaceListResp = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_PLACE_LIST,
                        &RoamPlaceListReq {
                            include_archived: archived,
                            include_config_things: all_things,
                            limit: 100,
                        },
                    )?;
                    let txt = format!("{} places, {} things", resp.places.len(), resp.things.len());
                    emit_roam(json || global_json, &resp, &txt)?;
                }
                other => {
                    return Err(format!(
                        "Invalid place op '{other}'; expected list, create, move, archive, or restore."
                    ));
                }
            }
            Ok(())
        }
        RoamAction::Plugin {
            op,
            name,
            dir,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            match op.as_str() {
                "new" => {
                    let pname = name
                        .map(|n| n.trim().to_owned())
                        .filter(|n| !n.is_empty())
                        .ok_or_else(|| "--name is required for plugin new".to_owned())?;
                    validate_roam_plugin_name(&pname, false).map_err(|e| e.to_string())?;
                    let root = dir.unwrap_or_else(|| sd.join("plugins").join(&pname));
                    scaffold_roam_plugin(&root, &pname)?;
                    let val = serde_json::json!({ "ok": true, "name": pname, "path": root.display().to_string() });
                    emit_roam(
                        json || global_json,
                        &val,
                        &format!("Scaffolded plugin {pname} at {}", root.display()),
                    )
                }
                "validate" => {
                    let root =
                        dir.ok_or_else(|| "--dir is required for plugin validate".to_owned())?;
                    let (manifest, warnings) = validate_roam_plugin_dir(&root)?;
                    let val = serde_json::json!({
                        "ok": true,
                        "name": manifest.name,
                        "title": manifest.title,
                        "warnings": warnings,
                    });
                    emit_roam(
                        json || global_json,
                        &val,
                        &format!(
                            "OK: plugin {} valid ({} warning(s))",
                            manifest.name,
                            warnings.len()
                        ),
                    )
                }
                "on" | "off" => {
                    let pname = name
                        .map(|n| n.trim().to_owned())
                        .filter(|n| !n.is_empty())
                        .ok_or_else(|| "--name is required for plugin on/off".to_owned())?;
                    let enabled = op == "on";
                    let resp: RoamPluginToggleResp = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_PLUGIN_TOGGLE,
                        &RoamPluginToggleReq {
                            name: pname,
                            enabled,
                            is_tv_kiosk: false,
                        },
                    )?;
                    emit_roam(
                        json || global_json,
                        &resp,
                        &format!("Plugin {} enabled={}", resp.name, resp.enabled),
                    )
                }
                "apply" => {
                    let resp: RoamPluginApplyResp =
                        rpc_call_empty(&sd, SocketPlane::Client, CMD_ROAM_PLUGIN_APPLY)?;
                    emit_roam(
                        json || global_json,
                        &resp,
                        &format!(
                            "Applied plugins: active={} off={} shadowed={} refused={}",
                            resp.active_count,
                            resp.off_count,
                            resp.shadowed_count,
                            resp.refused_count
                        ),
                    )
                }
                "info" => {
                    let pname = name
                        .map(|n| n.trim().to_owned())
                        .filter(|n| !n.is_empty())
                        .ok_or_else(|| "--name is required for plugin info".to_owned())?;
                    let resp: RoamPluginListResp =
                        rpc_call_empty(&sd, SocketPlane::Client, CMD_ROAM_PLUGIN_LIST)?;
                    let row = resp
                        .plugins
                        .iter()
                        .find(|p| p.name == pname && p.verdict != RoamPluginVerdict::Shadowed)
                        .or_else(|| resp.plugins.iter().find(|p| p.name == pname))
                        .ok_or_else(|| format!("Plugin '{pname}' not found"))?;
                    emit_roam(
                        json || global_json,
                        row,
                        &format_roam_plugin_info_human(row),
                    )
                }
                "list" => {
                    let resp: RoamPluginListResp =
                        rpc_call_empty(&sd, SocketPlane::Client, CMD_ROAM_PLUGIN_LIST)?;
                    emit_roam(
                        json || global_json,
                        &resp,
                        &format!(
                            "{} plugins (active={} off={} shadowed={} refused={})",
                            resp.plugins.len(),
                            resp.active_count,
                            resp.off_count,
                            resp.shadowed_count,
                            resp.refused_count
                        ),
                    )
                }
                other => Err(format!(
                    "Invalid plugin op '{other}'; expected list, info, on, off, apply, new, or validate."
                )),
            }
        }
        RoamAction::Docs {
            doc,
            outline,
            section,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: RoamDocsResp = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_DOCS_READ,
                &RoamDocsReq {
                    doc,
                    outline,
                    section,
                },
            )?;
            let human = format_roam_docs_human(&resp);
            emit_roam(json || global_json, &resp, &human)
        }
        RoamAction::Invite {
            op,
            place,
            role,
            id,
            slug,
            principal,
            ttl_secs,
            max_uses,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            match op.as_str() {
                "create" => {
                    let r = parse_role(role.as_deref().unwrap_or("participant"))?;
                    if r == RoamRole::Admin {
                        return Err("Invite links cannot grant Admin directly.".to_owned());
                    }
                    if r == RoamRole::None {
                        return Err(
                            "Invite links must grant viewer, participant, or editor.".to_owned()
                        );
                    }
                    let inv: RoamInviteDto = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_INVITE_CREATE,
                        &RoamInviteCreateReq {
                            scope_place_id: place.unwrap_or_else(|| "global".to_owned()),
                            scope_thing_id: None,
                            role: r,
                            max_uses: max_uses.unwrap_or(0),
                            ttl_secs: ttl_secs.unwrap_or(3600),
                            is_tv_kiosk: false,
                        },
                    )?;
                    emit_roam(
                        json || global_json,
                        &inv,
                        &format!("Invite created: {} (/r/{})", inv.invite_id, inv.slug),
                    )?;
                }
                "redeem" => {
                    let slug =
                        slug.ok_or_else(|| "--slug is required for invite redeem".to_owned())?;
                    let principal_id = principal
                        .ok_or_else(|| "--principal is required for invite redeem".to_owned())?;
                    let resp: RoamRoleSetResp = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_ROLE_SET,
                        &RoamRoleSetReq {
                            principal_id,
                            principal_kind: "person".to_owned(),
                            invite_slug: Some(slug.clone()),
                            ..RoamRoleSetReq::default()
                        },
                    )?;
                    emit_roam(
                        json || global_json,
                        &resp,
                        &format!(
                            "Invite /r/{slug} redeemed: {} -> {} ({:?})",
                            resp.principal_id, resp.place_id, resp.role
                        ),
                    )?;
                }
                "revoke" => {
                    let target =
                        id.ok_or_else(|| "--id is required for invite revoke".to_owned())?;
                    let ok: bool = rpc_call(
                        &sd,
                        SocketPlane::Client,
                        CMD_ROAM_INVITE_REVOKE,
                        &RoamInviteRevokeReq {
                            invite_id: target.clone(),
                            is_tv_kiosk: false,
                        },
                    )?;
                    emit_roam(
                        json || global_json,
                        &serde_json::json!({ "revoked": ok, "invite_id": target }),
                        &format!("Revoked {target}: {ok}"),
                    )?;
                }
                "list" => {
                    let resp: RoamInviteListResp =
                        rpc_call_empty(&sd, SocketPlane::Client, CMD_ROAM_INVITE_LIST)?;
                    let now_ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as i64)
                        .unwrap_or(0);
                    let human = format_roam_invites_human(&resp.invites, now_ns);
                    emit_roam(json || global_json, &resp, &human)?;
                }
                other => {
                    return Err(format!(
                        "Invalid invite op '{other}'; expected list, create, redeem, or revoke."
                    ));
                }
            }
            Ok(())
        }
        RoamAction::Thing {
            place,
            title,
            kind,
            inherit_mode,
            id,
            payload,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let parsed_kind = match kind.trim().to_ascii_lowercase().as_str() {
                "document" => RoamThingKind::Document,
                "canvas" => RoamThingKind::Canvas,
                "widget" => RoamThingKind::Widget,
                "instructions" => RoamThingKind::Instructions,
                "session_defaults" | "session-defaults" => RoamThingKind::SessionDefaults,
                "coding_tools" | "coding-tools" => RoamThingKind::CodingTools,
                "provider" => RoamThingKind::Provider,
                "ssh_host" | "ssh-host" => RoamThingKind::SshHost,
                "mcp_server" | "mcp-server" => RoamThingKind::McpServer,
                "a2a_policy" | "a2a-policy" => RoamThingKind::A2aPolicy,
                other => {
                    return Err(format!(
                        "Invalid thing kind '{other}'; expected document, canvas, widget, instructions, session_defaults, coding_tools, provider, ssh_host, mcp_server, or a2a_policy."
                    ));
                }
            };
            let mode = match inherit_mode.trim().to_ascii_lowercase().as_str() {
                "inherit" => RoamInheritMode::Inherit,
                "override" | "override_here" | "override-here" => RoamInheritMode::OverrideHere,
                "disable" | "disable_here" | "disable-here" => RoamInheritMode::DisableHere,
                other => {
                    return Err(format!(
                        "Invalid inherit mode '{other}'; expected inherit, override_here, or disable_here."
                    ));
                }
            };
            let thing_id = id.unwrap_or_else(|| default_roam_thing_id(&place, parsed_kind, &title));
            let saved: RoamThingDto = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_THING_UPSERT,
                &RoamThingDto {
                    thing_id,
                    place_id: place,
                    kind: parsed_kind,
                    inherit_mode: mode,
                    title,
                    payload_json: payload,
                    updated_ns: 0,
                },
            )?;
            emit_roam(
                json || global_json,
                &saved,
                &format!("Thing saved: {} ({})", saved.thing_id, saved.title),
            )
        }
        RoamAction::Canvas {
            op,
            place,
            tool,
            text,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let canvas_op = op.trim().to_ascii_lowercase();
            if !matches!(canvas_op.as_str(), "list" | "add" | "append" | "undo") {
                return Err(format!(
                    "Invalid canvas op '{canvas_op}'; expected list, add, append, or undo."
                ));
            }
            let parsed_tool = match tool.trim().to_ascii_lowercase().as_str() {
                "text" => RoamCanvasTool::Text,
                "pen" => RoamCanvasTool::Pen,
                "box" => RoamCanvasTool::Box,
                "ellipse" => RoamCanvasTool::Ellipse,
                "line" => RoamCanvasTool::Line,
                "arrow" => RoamCanvasTool::Arrow,
                "eraser" => RoamCanvasTool::Eraser,
                other => {
                    return Err(format!(
                        "Invalid canvas tool '{other}'; expected text, pen, box, ellipse, line, arrow, or eraser."
                    ));
                }
            };
            let payload_json = match text {
                Some(t) if !t.trim().is_empty() => {
                    serde_json::json!({ "text": t.trim() }).to_string()
                }
                _ => String::new(),
            };
            let ops: Vec<RoamCanvasOpDto> = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_CANVAS_OP,
                &RoamCanvasOpReq {
                    place_id: place,
                    author_id: "cli".to_owned(),
                    action: canvas_op,
                    tool: parsed_tool,
                    payload_json,
                    is_tv_kiosk: false,
                },
            )?;
            emit_roam(
                json || global_json,
                &ops,
                &format!("{} canvas op(s)", ops.len()),
            )
        }
        RoamAction::Steps {
            session,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: RoamStepsInfoResp = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_STEPS_INFO,
                &RoamStepsInfoReq {
                    session_id: session,
                },
            )?;
            emit_roam(
                json || global_json,
                &resp,
                &format!("{} step(s): {}", resp.steps.len(), resp.overview),
            )
        }
        RoamAction::Presence {
            session,
            join,
            leave,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            if join.is_some() && leave.is_some() {
                return Err("Pass either --join or --leave, not both.".to_owned());
            }
            let join = match join {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    if trimmed.is_empty() {
                        return Err("--join must be non-empty.".to_owned());
                    }
                    Some(trimmed)
                }
                None => None,
            };
            let leave = match leave {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    if trimmed.is_empty() {
                        return Err("--leave must be non-empty.".to_owned());
                    }
                    Some(trimmed)
                }
                None => None,
            };
            let member = if let Some(principal_id) = leave {
                Some(srx_proto::RoamPresenceDto {
                    principal_id,
                    display_name: String::new(),
                    is_agent: false,
                    role: RoamRole::Participant,
                    cursor_x: None,
                    cursor_y: None,
                    last_seen_ns: -1,
                })
            } else {
                join.map(|name| {
                    let slug: String = name
                        .to_ascii_lowercase()
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .collect();
                    srx_proto::RoamPresenceDto {
                        principal_id: format!(
                            "cli-{}",
                            if slug.is_empty() { "user" } else { &slug }
                        ),
                        display_name: name,
                        is_agent: false,
                        role: RoamRole::Participant,
                        cursor_x: None,
                        cursor_y: None,
                        last_seen_ns: 0,
                    }
                })
            };
            let resp: RoamPresenceSyncResp = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_PRESENCE_SYNC,
                &RoamPresenceSyncReq {
                    session_id: session,
                    member,
                },
            )?;
            emit_roam(
                json || global_json,
                &resp,
                &format!("{} participant(s) present", resp.members.len()),
            )
        }
        RoamAction::ReadMark {
            session,
            principal,
            ts,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let last_answered_ns = ts.unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0)
            });
            let _resp: serde_json::Value = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_READ_MARK,
                &RoamReadMarkReq {
                    session_id: session.clone(),
                    principal_id: principal.clone(),
                    last_answered_ns,
                },
            )?;
            let out = serde_json::json!({
                "ok": true,
                "session_id": session,
                "principal_id": principal,
                "last_answered_ns": last_answered_ns,
            });
            emit_roam(
                json || global_json,
                &out,
                &format!("Read mark saved: {session} ({principal}) @ {last_answered_ns}"),
            )
        }
        RoamAction::RoleSet {
            place_id,
            principal_id,
            role,
            receipt,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let r = parse_role(&role)?;
            let resp: RoamRoleSetResp = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_ROLE_SET,
                &RoamRoleSetReq {
                    place_id,
                    principal_id,
                    principal_kind: "person".to_owned(),
                    role: r,
                    approval_receipt_id: receipt,
                    is_tv_kiosk: false,
                    ..RoamRoleSetReq::default()
                },
            )?;
            emit_roam(
                json || global_json,
                &resp,
                &format!("Role updated: {} -> {:?}", resp.principal_id, resp.role),
            )
        }
        RoamAction::Inbox {
            op,
            id,
            decision,
            text,
            title,
            kind,
            place,
            role,
            receipt,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            if op == "create" {
                let req_title =
                    title.ok_or_else(|| "--title is required for inbox create".to_owned())?;
                let req_kind = match kind
                    .as_deref()
                    .unwrap_or("question")
                    .trim()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "question" => RoamRequestKind::Question,
                    "elevation" => RoamRequestKind::Elevation,
                    "make-thing" | "makething" => RoamRequestKind::MakeThing,
                    "sign-in" | "signin" => RoamRequestKind::SignIn,
                    other => {
                        return Err(format!(
                            "Invalid inbox kind '{other}'; expected question, elevation, make-thing, or sign-in."
                        ));
                    }
                };
                let item: RoamInboxItemDto = rpc_call(
                    &sd,
                    SocketPlane::Client,
                    CMD_ROAM_INBOX_RESPOND,
                    &RoamInboxRespondReq {
                        decision: "create".to_owned(),
                        response_text: text.unwrap_or_default(),
                        place_id: place.or_else(|| Some("global".to_owned())),
                        kind: Some(req_kind),
                        title: Some(req_title),
                        ..RoamInboxRespondReq::default()
                    },
                )?;
                emit_roam(
                    json || global_json,
                    &item,
                    &format!("Inbox item created: {} ({})", item.request_id, item.title),
                )?;
            } else if op == "respond" {
                let req_id = id.ok_or_else(|| "--id is required for inbox respond".to_owned())?;
                let granted_role = match role.as_deref() {
                    Some(r) => Some(parse_role(r)?),
                    None => None,
                };
                let resp: RoamInboxItemDto = rpc_call(
                    &sd,
                    SocketPlane::Client,
                    CMD_ROAM_INBOX_RESPOND,
                    &RoamInboxRespondReq {
                        request_id: req_id.clone(),
                        decision: decision.unwrap_or_else(|| "submit".to_owned()),
                        response_text: text.unwrap_or_default(),
                        granted_role,
                        approval_receipt_id: receipt,
                        is_tv_kiosk: false,
                        ..RoamInboxRespondReq::default()
                    },
                )?;
                emit_roam(
                    json || global_json,
                    &resp,
                    &format!("Inbox item resolved: {req_id}"),
                )?;
            } else if op == "list" {
                let items: Vec<RoamInboxItemDto> =
                    rpc_call_empty(&sd, SocketPlane::Client, CMD_ROAM_INBOX_LIST)?;
                emit_roam(
                    json || global_json,
                    &items,
                    &format!("{} inbox requests", items.len()),
                )?;
            } else {
                return Err(format!(
                    "Invalid inbox op '{op}'; expected list, create, or respond."
                ));
            }
            Ok(())
        }
        RoamAction::SearchMsg {
            query,
            place,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: RoamSearchMessagesResp = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_SEARCH_MESSAGES,
                &RoamSearchMessagesReq {
                    query,
                    place_id: place,
                    limit: 50,
                },
            )?;
            emit_roam(json || global_json, &resp, &format_roam_search_human(&resp))
        }
        RoamAction::Handoff {
            session_id,
            summary,
            state_dir,
            json,
        } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: RoamHandoffResetResp = rpc_call(
                &sd,
                SocketPlane::Client,
                CMD_ROAM_HANDOFF_RESET,
                &RoamHandoffResetReq {
                    session_id,
                    summary,
                    is_tv_kiosk: false,
                },
            )?;
            emit_roam(
                json || global_json,
                &resp,
                &format!(
                    "Handoff saved ({} B, redacted={}, prior_preserved={})",
                    resp.scrubbed_bytes, resp.secrets_redacted, resp.prior_messages_preserved
                ),
            )
        }
        RoamAction::Apply { state_dir, json } => {
            let sd = state_dir.unwrap_or_else(default_state_dir);
            let resp: RoamPluginApplyResp =
                rpc_call_empty(&sd, SocketPlane::Client, CMD_ROAM_PLUGIN_APPLY)?;
            emit_roam(
                json || global_json,
                &resp,
                &format!(
                    "OK: config and plugins reloaded (active={} off={} shadowed={} refused={})",
                    resp.active_count, resp.off_count, resp.shadowed_count, resp.refused_count
                ),
            )
        }
    }
}

/// Validates a Roam plugin directory offline without executing plugin code.
pub fn validate_roam_plugin_dir(
    root: &Path,
) -> Result<(srx_proto::RoamPluginManifestDto, Vec<String>), String> {
    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|e| format!("Failed inspecting plugin dir {}: {e}", root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(format!(
            "Refusing to validate non-directory or symlinked plugin root {}",
            root.display()
        ));
    }
    let manifest_path = root.join("plugin.json");
    let raw = read_regular_file_bounded(&manifest_path, srx_proto::ROAM_MANIFEST_MAX_BYTES)?;
    let policy = srx_proto::RoamPluginDevicePolicyDto::default();
    let (manifest, mut warnings) =
        srx_policy::validate_roam_plugin_manifest(raw.as_bytes(), false, &policy)
            .map_err(|e| format!("Invalid plugin manifest {}: {e}", manifest_path.display()))?;
    let readme = root.join("README.md");
    match std::fs::symlink_metadata(&readme) {
        Ok(_) => {
            let _ = read_regular_file_bounded(&readme, srx_proto::MAX_ROAM_INLINE_BYTES)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting {}: {e}", readme.display())),
    }
    let docs_dir = root.join("docs");
    match std::fs::symlink_metadata(&docs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "Refusing non-directory or symlinked docs dir {}",
                    docs_dir.display()
                ));
            }
            let mut md_entries: Vec<(String, PathBuf)> = std::fs::read_dir(&docs_dir)
                .map_err(|e| format!("Failed reading {}: {e}", docs_dir.display()))?
                .filter_map(|res| {
                    let e = res.ok()?;
                    let path = e.path();
                    let name = path.file_name()?.to_str()?;
                    if name.ends_with(".md") {
                        Some((name.to_owned(), path))
                    } else {
                        None
                    }
                })
                .collect();
            md_entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (file_name, entry_path) in md_entries {
                let _ = read_regular_file_bounded(&entry_path, srx_proto::MAX_ROAM_INLINE_BYTES)?;
                let stem = file_name.strip_suffix(".md").unwrap_or("");
                let stem_valid = !stem.is_empty()
                    && stem.len() <= 64
                    && stem.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                    });
                if !stem_valid {
                    warnings.push(format!(
                        "docs/{file_name} has invalid subdoc stem and will be skipped by srxd"
                    ));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Failed inspecting {}: {e}", docs_dir.display())),
    }
    Ok((manifest, warnings))
}

/// Scaffolds a clean-room `Apache-2.0` Roam plugin directory with zero script execution.
pub fn scaffold_roam_plugin(root: &Path, name: &str) -> Result<(), String> {
    validate_roam_plugin_name(name, false).map_err(|e| e.to_string())?;
    let existing_manifest = root.join("plugin.json");
    if std::fs::symlink_metadata(&existing_manifest).is_ok() {
        return Err(format!(
            "Refusing to overwrite existing plugin manifest at {}",
            existing_manifest.display()
        ));
    }
    let confined = srx_sys::ensure_clean_dir(root, "roam-plugin-root")
        .map_err(|e| format!("Failed creating plugin root dir: {e}"))?;
    let manifest = serde_json::json!({
        "$schema": "https://sharbh.dev/schema/roam-plugin.json",
        "name": name,
        "version": "0.1.0",
        "title": name,
        "description": "Clean-room Sharbh Roam plugin.",
        "requires": [],
        "default": "on",
    });
    let json_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    let readme = format!("# {name}\n\nClean-room Sharbh Roam plugin.\n");
    let changelog = "## [0.1.0]\n\n- Initial scaffold.\n";
    let overview = format!("# {name} Overview\n\nDeclarative zero-JS plugin documentation.\n");
    let lib_rs = "// Clean-room Apache-2.0 Roam plugin facet entrypoint.\n";
    srx_sys::write_atomic_batch_under(
        &srx_sys::NativeFs,
        &confined,
        &[
            ("plugin.json", json_bytes.as_slice()),
            ("README.md", readme.as_bytes()),
            ("CHANGELOG.md", changelog.as_bytes()),
            ("docs/overview.md", overview.as_bytes()),
            ("src/lib.rs", lib_rs.as_bytes()),
        ],
    )
    .map_err(|e| format!("Failed writing plugin scaffold files: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod roam_cli_tests {
    use super::*;

    #[test]
    fn strip_jsonc_removes_comments_and_trailing_commas() -> Result<(), Box<dyn std::error::Error>>
    {
        let raw = "{\n  // comment\n  \"port\": 8799,\n}";
        let clean = strip_jsonc(raw);
        let v: serde_json::Value = serde_json::from_str(&clean)?;
        assert_eq!(v["port"], 8799);
        Ok(())
    }

    #[test]
    fn scaffold_roam_plugin_emits_valid_manifest() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("srx-plugin-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        scaffold_roam_plugin(&dir, "acme.polls")?;
        let raw = std::fs::read(dir.join("plugin.json"))?;
        let policy = srx_proto::RoamPluginDevicePolicyDto::default();
        let (m, warns) = srx_policy::validate_roam_plugin_manifest(&raw, false, &policy)?;
        assert_eq!(m.name, "acme.polls");
        assert!(warns.is_empty());
        assert!(dir.join("README.md").is_file());
        assert!(dir.join("CHANGELOG.md").is_file());
        assert!(dir.join("docs/overview.md").is_file());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn plugin_validate_accepts_scaffold_and_rejects_bad_manifest()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("srx-plugin-val-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        scaffold_roam_plugin(&dir, "acme.valid")?;
        let (m, warns) = validate_roam_plugin_dir(&dir)?;
        assert_eq!(m.name, "acme.valid");
        assert!(warns.is_empty());

        std::fs::write(dir.join("plugin.json"), r#"{"name":"BAD NAME"}"#)?;
        assert!(validate_roam_plugin_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn strip_jsonc_preserves_utf8_and_commas_inside_strings()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = r#"{"label":"café 日本語,}", "list":["a, ]",],}"#;
        let clean = strip_jsonc(raw);
        let v: serde_json::Value = serde_json::from_str(&clean)?;
        assert_eq!(v["label"], "café 日本語,}");
        assert_eq!(v["list"][0], "a, ]");
        Ok(())
    }

    #[test]
    fn cmd_import_roam_rejects_symlink_source_target_and_oversized_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "srx-roam-import-test-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root)?;

        let pi = root.join("pi.json");
        std::fs::write(&pi, r#"{"\u0063ommand":"echo hi","ok":true}"#)?;
        assert!(cmd_import_roam(&root, true, true).is_ok());
        let yaml_path = root.join(".srx").join("roam-import.yaml");
        let yaml = std::fs::read_to_string(&yaml_path)?;
        assert!(yaml.contains("blocked_count: 1"));

        let oversized = vec![b' '; MAX_ROAM_IMPORT_BYTES + 16];
        std::fs::write(&pi, oversized)?;
        assert!(cmd_import_roam(&root, false, true).is_err());

        #[cfg(unix)]
        {
            let secret = root.join("secret.json");
            std::fs::write(&secret, r#"{"ok":true}"#)?;
            let _ = std::fs::remove_file(&pi);
            std::os::unix::fs::symlink(&secret, &pi)?;
            assert!(cmd_import_roam(&root, false, true).is_err());
            let _ = std::fs::remove_file(&pi);
            std::fs::write(&pi, r#"{"ok":true}"#)?;

            let _ = std::fs::remove_file(&yaml_path);
            let victim = root.join("victim.txt");
            std::fs::write(&victim, "keep")?;
            std::os::unix::fs::symlink(&victim, &yaml_path)?;
            assert!(cmd_import_roam(&root, true, true).is_err());
            assert_eq!(std::fs::read_to_string(&victim)?, "keep");

            let _ = std::fs::remove_dir_all(root.join(".srx"));
            let outside = root.join("outside");
            std::fs::create_dir_all(&outside)?;
            std::os::unix::fs::symlink(&outside, root.join(".srx"))?;
            assert!(cmd_import_roam(&root, true, true).is_err());
        }

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn roam_cli_parses_presence_leave_and_read_mark() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrap {
            #[command(subcommand)]
            action: RoamAction,
        }
        let leave = Wrap::try_parse_from(["roam", "presence", "--leave", "cli-op"])
            .unwrap_or_else(|e| panic!("presence --leave parse failed: {e}"));
        match leave.action {
            RoamAction::Presence { leave, .. } => assert_eq!(leave.as_deref(), Some("cli-op")),
            other => panic!("unexpected action: {other:?}"),
        }
        let rm = Wrap::try_parse_from([
            "roam",
            "read-mark",
            "--session",
            "s1",
            "--principal",
            "u1",
            "--ts",
            "99",
        ])
        .unwrap_or_else(|e| panic!("read-mark parse failed: {e}"));
        match rm.action {
            RoamAction::ReadMark {
                session,
                principal,
                ts,
                ..
            } => {
                assert_eq!(session, "s1");
                assert_eq!(principal, "u1");
                assert_eq!(ts, Some(99));
            }
            other => panic!("unexpected action: {other:?}"),
        }
        let cv = Wrap::try_parse_from(["roam", "canvas", "add", "--tool", "box", "--text", "Arch"])
            .unwrap_or_else(|e| panic!("canvas --tool parse failed: {e}"));
        match cv.action {
            RoamAction::Canvas { tool, text, .. } => {
                assert_eq!(tool, "box");
                assert_eq!(text.as_deref(), Some("Arch"));
            }
            other => panic!("unexpected action: {other:?}"),
        }
        let pl = Wrap::try_parse_from([
            "roam",
            "place",
            "create",
            "--title",
            "Lab",
            "--parent",
            "global",
            "--isolated",
        ])
        .unwrap_or_else(|e| panic!("place create parse failed: {e}"));
        match pl.action {
            RoamAction::Place {
                op,
                title,
                parent,
                isolated,
                ..
            } => {
                assert_eq!(op, "create");
                assert_eq!(title.as_deref(), Some("Lab"));
                assert_eq!(parent.as_deref(), Some("global"));
                assert!(isolated);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        let plist = Wrap::try_parse_from(["roam", "place", "list", "--archived", "--all-things"])
            .unwrap_or_else(|e| panic!("place list parse failed: {e}"));
        match plist.action {
            RoamAction::Place {
                op,
                all_things,
                archived,
                ..
            } => {
                assert_eq!(op, "list");
                assert!(all_things);
                assert!(archived);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        let inb = Wrap::try_parse_from([
            "roam",
            "inbox",
            "respond",
            "--id",
            "req-1",
            "--decision",
            "approve",
            "--role",
            "admin",
            "--receipt",
            "rcpt-1",
        ])
        .unwrap_or_else(|e| panic!("inbox respond parse failed: {e}"));
        match inb.action {
            RoamAction::Inbox {
                op,
                id,
                decision,
                role,
                receipt,
                ..
            } => {
                assert_eq!(op, "respond");
                assert_eq!(id.as_deref(), Some("req-1"));
                assert_eq!(decision.as_deref(), Some("approve"));
                assert_eq!(role.as_deref(), Some("admin"));
                assert_eq!(receipt.as_deref(), Some("rcpt-1"));
            }
            other => panic!("unexpected action: {other:?}"),
        }

        let docs_cmd = Wrap::try_parse_from(["roam", "docs", "--doc", "roam.plugins", "--outline"])
            .unwrap_or_else(|e| panic!("docs outline parse failed: {e}"));
        match docs_cmd.action {
            RoamAction::Docs { doc, outline, .. } => {
                assert_eq!(doc.as_deref(), Some("roam.plugins"));
                assert!(outline);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        let outline_txt = format_roam_docs_human(&RoamDocsResp {
            docs: Vec::new(),
            headings: vec!["# Guide".to_owned(), "## Usage".to_owned()],
            body: String::new(),
        });
        assert_eq!(outline_txt, "# Guide\n## Usage");

        let index_txt = format_roam_docs_human(&RoamDocsResp {
            docs: vec![srx_proto::RoamDocSummaryDto {
                id: "roam.plugins".to_owned(),
                title: "Sharbh Roam Plugins".to_owned(),
                description: "Guide".to_owned(),
                state: "Guide".to_owned(),
            }],
            headings: Vec::new(),
            body: String::new(),
        });
        assert!(index_txt.contains("1 documented item(s)"));
        assert!(index_txt.contains("roam.plugins [Guide]"));

        let body_txt = format_roam_docs_human(&RoamDocsResp {
            docs: Vec::new(),
            headings: vec!["# Ignored".to_owned()],
            body: "Full text".to_owned(),
        });
        assert_eq!(body_txt, "Full text");

        let info_txt = format_roam_plugin_info_human(&RoamPluginRowDto {
            name: "acme.hello".to_owned(),
            title: "Hello".to_owned(),
            description: "Demo".to_owned(),
            version: None,
            source: srx_proto::RoamPluginSourceKind::InstanceFolder,
            path: "/tmp/hello".to_owned(),
            required: false,
            enabled: false,
            verdict: RoamPluginVerdict::Refused,
            requires: vec!["srx.auth".to_owned()],
            warnings: vec!["unknown field".to_owned()],
            reason: Some("denied by device policy".to_owned()),
        });
        assert!(info_txt.contains("requires: srx.auth"));
        assert!(info_txt.contains("reason: denied by device policy"));
        assert!(info_txt.contains("warning: unknown field"));

        let search_txt = format_roam_search_human(&RoamSearchMessagesResp {
            hits: vec![srx_proto::RoamMessageHitDto {
                msg_id: "m-1".to_owned(),
                place_id: "global".to_owned(),
                session_id: "s-1".to_owned(),
                sender_label: "op".to_owned(),
                snippet: "tok ghp_1234567890abcdefghijklmnopqrstuvwx99 ok".to_owned(),
                committed_ns: 0,
            }],
            truncated: false,
        });
        assert!(search_txt.contains("1 message hit(s)"));
        assert!(search_txt.contains("[s-1] op:"));
        assert!(!search_txt.contains("ghp_1234567890"));
    }

    #[test]
    fn strip_jsonc_handles_block_comments_and_cmd_roam_rejects_invalid_args()
    -> Result<(), Box<dyn std::error::Error>> {
        let raw = r#"{"a":/* mid */1, "keep":"/* not comment */", /* tail */ }"#;
        let clean = strip_jsonc(raw);
        let v: serde_json::Value = serde_json::from_str(&clean)?;
        assert_eq!(v["a"], 1);
        assert_eq!(v["keep"], "/* not comment */");
        let unterminated = strip_jsonc("{\"a\":1} /* open");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&unterminated)?["a"],
            1
        );

        assert!(
            cmd_roam(
                RoamAction::Onboard {
                    step: Some(12),
                    reset: false,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Place {
                    op: "bogus".to_owned(),
                    id: None,
                    title: None,
                    parent: None,
                    isolated: false,
                    target: None,
                    dry_run: false,
                    all_things: false,
                    archived: false,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Plugin {
                    op: "bogus".to_owned(),
                    name: None,
                    dir: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Plugin {
                    op: "info".to_owned(),
                    name: Some("   ".to_owned()),
                    dir: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Invite {
                    op: "bogus".to_owned(),
                    place: None,
                    role: None,
                    id: None,
                    slug: None,
                    principal: None,
                    ttl_secs: None,
                    max_uses: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Thing {
                    place: "global".to_owned(),
                    title: "X".to_owned(),
                    kind: "bogus".to_owned(),
                    inherit_mode: "inherit".to_owned(),
                    id: None,
                    payload: "{}".to_owned(),
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Thing {
                    place: "global".to_owned(),
                    title: "X".to_owned(),
                    kind: "document".to_owned(),
                    inherit_mode: "bogus".to_owned(),
                    id: None,
                    payload: "{}".to_owned(),
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Canvas {
                    op: "bogus".to_owned(),
                    place: "global".to_owned(),
                    tool: "text".to_owned(),
                    text: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Canvas {
                    op: "list".to_owned(),
                    place: "global".to_owned(),
                    tool: "bogus".to_owned(),
                    text: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Presence {
                    session: "s1".to_owned(),
                    join: Some("a".to_owned()),
                    leave: Some("b".to_owned()),
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Inbox {
                    op: "bogus".to_owned(),
                    id: None,
                    decision: None,
                    text: None,
                    title: None,
                    kind: None,
                    place: None,
                    role: None,
                    receipt: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Inbox {
                    op: "create".to_owned(),
                    id: None,
                    decision: None,
                    text: None,
                    title: Some("Hi".to_owned()),
                    kind: Some("bogus".to_owned()),
                    place: None,
                    role: None,
                    receipt: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );

        #[cfg(unix)]
        {
            let dir =
                std::env::temp_dir().join(format!("srx-plugin-symroot-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let real = dir.join("real");
            let link = dir.join("link");
            scaffold_roam_plugin(&real, "acme.sym")?;
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(validate_roam_plugin_dir(&link).is_err());
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    #[test]
    fn invite_formatting_badges_states_and_cli_rejects_bad_roles_and_blank_presence() {
        let base = RoamInviteDto {
            invite_id: "inv-1".to_owned(),
            slug: "slug-1".to_owned(),
            scope_place_id: "global".to_owned(),
            scope_thing_id: None,
            role: RoamRole::Participant,
            max_uses: 2,
            used_count: 1,
            expires_ns: 200,
            revoked_ns: None,
        };
        let out = format_roam_invites_human(
            &[
                base.clone(),
                RoamInviteDto {
                    invite_id: "inv-2".to_owned(),
                    used_count: 2,
                    ..base.clone()
                },
                RoamInviteDto {
                    invite_id: "inv-3".to_owned(),
                    expires_ns: 100,
                    ..base.clone()
                },
                RoamInviteDto {
                    invite_id: "inv-4".to_owned(),
                    revoked_ns: Some(50),
                    ..base
                },
            ],
            100,
        );
        assert!(out.starts_with("4 invite(s)"));
        assert!(out.contains("inv-1 /r/slug-1 place=global role=Participant uses=1/2\n"));
        assert!(out.contains("inv-2 /r/slug-1 place=global role=Participant uses=2/2 [exhausted]"));
        assert!(out.contains("inv-3 /r/slug-1 place=global role=Participant uses=1/2 [expired]"));
        assert!(out.contains("inv-4 /r/slug-1 place=global role=Participant uses=1/2 [revoked]"));

        for bad_role in ["admin", "none"] {
            assert!(
                cmd_roam(
                    RoamAction::Invite {
                        op: "create".to_owned(),
                        place: None,
                        role: Some(bad_role.to_owned()),
                        id: None,
                        slug: None,
                        principal: None,
                        ttl_secs: None,
                        max_uses: None,
                        state_dir: None,
                        json: true,
                    },
                    true,
                )
                .is_err()
            );
        }
        assert!(
            cmd_roam(
                RoamAction::Presence {
                    session: "default".to_owned(),
                    join: Some("   ".to_owned()),
                    leave: None,
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
        assert!(
            cmd_roam(
                RoamAction::Presence {
                    session: "default".to_owned(),
                    join: None,
                    leave: Some("  ".to_owned()),
                    state_dir: None,
                    json: true,
                },
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn default_roam_ids_scope_things_by_place_and_kind_and_slugify_places() {
        assert_ne!(
            default_roam_thing_id("global", RoamThingKind::Instructions, "Rules"),
            default_roam_thing_id("p1", RoamThingKind::Instructions, "Rules")
        );
        assert_ne!(
            default_roam_thing_id("global", RoamThingKind::Document, "Rules"),
            default_roam_thing_id("global", RoamThingKind::Instructions, "Rules")
        );
        assert_eq!(
            default_roam_place_id(Some("Frontend App")),
            "place-frontend-app"
        );
    }

    #[test]
    fn scaffold_refuses_overwrite_and_validate_checks_readme_and_docs()
    -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("srx-plugin-wave37-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        scaffold_roam_plugin(&dir, "acme.wave37")?;
        assert!(scaffold_roam_plugin(&dir, "acme.wave37").is_err());

        let bad_doc = dir.join("docs/Bad Name.md");
        std::fs::write(&bad_doc, "# Bad\n")?;
        let (_, warnings) = validate_roam_plugin_dir(&dir)?;
        assert!(
            warnings.iter().any(|w| w.contains("Bad Name.md")),
            "expected warning for Bad Name.md, got: {warnings:?}"
        );
        std::fs::remove_file(&bad_doc)?;

        let huge_doc = dir.join("docs/huge.md");
        std::fs::write(&huge_doc, vec![b'x'; srx_proto::MAX_ROAM_INLINE_BYTES + 16])?;
        assert!(validate_roam_plugin_dir(&dir).is_err());
        std::fs::remove_file(&huge_doc)?;

        #[cfg(unix)]
        {
            let target = dir.join("outside.md");
            std::fs::write(&target, "# Target\n")?;
            let readme = dir.join("README.md");
            std::fs::remove_file(&readme)?;
            std::os::unix::fs::symlink(&target, &readme)?;
            assert!(validate_roam_plugin_dir(&dir).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
