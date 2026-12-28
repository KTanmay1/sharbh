//! CLI subcommands for `srx journal` and `srx notes` (`design/outliner.md` Wave 1C).
//!
//! Dispatches all graph and file-patch operations over `SocketPlane::Client` to `srxd`.

use crate::client::rpc_call_structured;
use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use srx_proto::{
    CMD_GRAPH_BACKLINKS, CMD_GRAPH_DATALOG_QUERY, CMD_GRAPH_FORCE_LAYOUT, CMD_GRAPH_NEIGHBORS,
    CMD_GRAPH_PAGE_LIST, CMD_GRAPH_QUERY, CMD_GRAPH_REINDEX_PATH, CMD_GRAPH_RESOLVE_REF,
    CMD_GRAPH_STATUS, CMD_OUTLINER_PATCH_FILE, CMD_OUTLINER_RENAME_PAGE, CMD_PDF_ANNOTATION_LIST,
    CMD_PDF_ANNOTATION_UPSERT, CMD_SRS_DUE_LIST, CMD_SRS_RECORD_REVIEW, CMD_WHITEBOARD_LOAD,
    CMD_WHITEBOARD_PATCH, DatalogResultPreset, GraphBacklinksReq, GraphBacklinksResp,
    GraphDatalogQueryReq, GraphDatalogQueryResp, GraphForceLayoutReq, GraphForceLayoutResp,
    GraphNeighborsReq, GraphNeighborsResp, GraphPageListReq, GraphPageListResp, GraphQueryReq,
    GraphQueryResp, GraphReindexPathReq, GraphReindexPathResp, GraphResolveRefReq,
    GraphResolveRefResp, GraphStatusReq, GraphStatusResp, OutlinerPatchFileReq,
    OutlinerPatchFileResp, OutlinerPatchOp, OutlinerRenamePageReq, OutlinerRenamePageResp,
    PdfAnnotationListReq, PdfAnnotationListResp, PdfAnnotationUpsertReq, PdfAnnotationUpsertResp,
    SocketPlane, SrsDueListReq, SrsDueListResp, SrsRating, SrsRecordReviewReq, SrsRecordReviewResp,
    WhiteboardLoadReq, WhiteboardLoadResp, WhiteboardPatchReq, WhiteboardPatchResp,
};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_OUTLINER_FILE_BYTES: usize = 600 * 1024;

/// Subcommands for `srx journal`.
#[derive(Debug, Subcommand)]
pub enum JournalAction {
    /// Show the daily journal path and vault graph status.
    Open {
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Date override formatted as `YYYY-MM-DD` or `YYYY_MM_DD`.
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Append one bullet entry to the daily journal via hash-guarded patch write.
    Append {
        text: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Date override formatted as `YYYY-MM-DD` or `YYYY_MM_DD`.
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes`.
#[derive(Debug, Subcommand)]
pub enum NotesAction {
    /// Show vault graph status and active lazy worker state.
    Status {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List indexed pages and journals in the vault.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Resolve a `[[page]]` or `((block-uuid))` reference.
    Read {
        target: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List linked backlinks and optional unlinked FTS5 mentions for a page slug.
    Backlinks {
        slug: String,
        #[arg(long)]
        unlinked: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a bounded flat `{{query ...}}` expression on the vault graph.
    Query {
        expr: String,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a stratified `#+BEGIN_QUERY` Datalog query on the vault graph (`0x0818`).
    Datalog {
        expr: String,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Force reindexing of one vault-relative Markdown or Org file (`0x0811`).
    Reindex {
        path: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle/cycle task marker (`TODO -> DOING -> DONE`) on a bullet index via CAS patch write.
    ToggleTask {
        path: String,
        block_idx: usize,
        #[arg(long)]
        later_now: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Atomically rename a vault page and rewrite matching wikilinks (`0x0820`).
    Rename {
        path: String,
        new_title: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Load, mutate, or passively import YAML whiteboards (`0x081C..=0x081D`).
    Whiteboard {
        #[command(subcommand)]
        action: WhiteboardCliAction,
    },
    /// List or add PDF annotation sidecar entries (`0x081E..=0x081F`).
    Pdf {
        #[command(subcommand)]
        action: PdfCliAction,
    },
    /// Show 1-2 hop graph neighbors for a page slug.
    Neighbors {
        slug: String,
        #[arg(long, default_value_t = 1)]
        depth: u8,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Spaced-repetition `#card` queue and review commands (`0x0819..=0x081A`).
    Srs {
        #[command(subcommand)]
        action: SrsCliAction,
    },
    /// Compute deterministic force-directed Graph View coordinates (`0x081B`).
    Graph {
        #[arg(long, default_value_t = 200)]
        max_nodes: u32,
        #[arg(long, default_value_t = 600)]
        max_edges: u32,
        #[arg(long, default_value_t = 80)]
        iterations: u16,
        #[arg(long)]
        svg: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List and apply reusable Logseq `template:: <name>` block templates.
    Template {
        #[command(subcommand)]
        action: TemplateAction,
    },
    /// Show the configured `default_home` page (or today's journal fallback).
    Home {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List or toggle favorited pages in `.srx/logseq.toml`.
    Favorites {
        #[command(subcommand)]
        action: FavoritesCliAction,
    },
}

/// Subcommands for `srx notes favorites`.
#[derive(Debug, Subcommand)]
pub enum FavoritesCliAction {
    /// List configured favorite pages from `.srx/logseq.toml`.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle a page slug in `.srx/logseq.toml` `[outliner].favorites`.
    Toggle {
        slug: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes template`.
#[derive(Debug, Subcommand)]
pub enum TemplateAction {
    /// List discovered `template:: <name>` definitions in the vault.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Expand and insert a named template into a vault note via CAS patch write.
    Apply {
        name: String,
        #[arg(long)]
        path: String,
        #[arg(long, default_value_t = 0)]
        block: usize,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes whiteboard`.
#[derive(Debug, Subcommand)]
pub enum WhiteboardCliAction {
    /// Load a YAML whiteboard by slug (`0x081C`).
    Load {
        slug: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add one shape (`rect|text|page_embed|block_embed`) to a whiteboard (`0x081D`).
    Add {
        slug: String,
        #[arg(long, default_value = "text")]
        kind: String,
        #[arg(long)]
        label: String,
        #[arg(long, default_value = "")]
        target: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Passively import a Logseq `.edn` whiteboard file into `whiteboards/<slug>.srx-board.yaml`.
    ImportEdn {
        file: PathBuf,
        slug: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes pdf`.
#[derive(Debug, Subcommand)]
pub enum PdfCliAction {
    /// List annotations from `assets/<stem>.pdf.annot.yaml` (`0x081E`).
    List {
        stem: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add a highlight or sticky note to `assets/<stem>.pdf.annot.yaml` (`0x081F`).
    Add {
        stem: String,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value = "highlight")]
        kind: String,
        #[arg(long)]
        note: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for `srx notes srs`.
#[derive(Debug, Subcommand)]
pub enum SrsCliAction {
    /// List due `#card` items for the vault.
    Due {
        #[arg(long, default_value_t = 25)]
        limit: u32,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Record an `SM-2` review rating (`again|hard|good|easy`) for a card block ID.
    Review {
        block_id: i64,
        rating: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_vault_root(vault: Option<PathBuf>) -> Result<PathBuf, String> {
    match vault {
        Some(p) => Ok(p),
        None => std::env::current_dir().map_err(|e| format!("cannot resolve current dir: {e}")),
    }
}

/// Converts a Unix timestamp in seconds into civil `(year, month, day)` in UTC (Howard Hinnant algorithm).
fn unix_secs_to_utc_ymd(secs: u64) -> (i64, u32, u32) {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn read_regular_capped(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("stat {label}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("open {label}: {e}"))?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {label}: {e}"))?;
    if bytes.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    Ok(bytes)
}

/// Parses a POSIX TZ footer into the standard UTC offset in seconds. Ignores daylight saving time.
///
/// The standard name is alphabetic (`IST`) or a bracketed numeric form (`<-03>`).
/// The offset field follows the name. POSIX inverts the sign (`IST-5:30` gives +05:30).
fn posix_tz_offset_secs(posix_tz: &str) -> i64 {
    let tail = match posix_tz.strip_prefix('<') {
        Some(rest) => match rest.split_once('>') {
            Some((_, after)) => after,
            None => return 0,
        },
        None => posix_tz.trim_start_matches(|c: char| c.is_ascii_alphabetic()),
    };
    if tail.is_empty() {
        return 0;
    }
    let neg = tail.starts_with('-');
    let rest = tail.trim_start_matches(['-', '+']);
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    if let Some(hh_s) = parts.next()
        && let Ok(hh) = hh_s.parse::<i64>()
        && hh <= 14
    {
        let mm = parts
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&m| m < 60)
            .unwrap_or(0);
        let mag = hh * 3600 + mm * 60;
        return if neg { mag } else { -mag };
    }
    0
}

fn local_tz_offset_secs() -> i64 {
    if let Ok(bytes) = std::fs::read("/etc/localtime")
        && bytes.starts_with(b"TZif")
        && let Some(last_nl) = bytes.iter().rposition(|&b| b == b'\n')
        && let Some(prev_nl) = bytes[..last_nl].iter().rposition(|&b| b == b'\n')
        && let Ok(posix_tz) = std::str::from_utf8(&bytes[prev_nl + 1..last_nl])
    {
        return posix_tz_offset_secs(posix_tz);
    }
    0
}

struct CliVaultSettings {
    pages_dir: String,
    journals_dir: String,
    is_org: bool,
    default_home: Option<String>,
    favorites: Vec<String>,
}

fn sanitize_cli_page_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty()
        || trimmed.chars().count() > 128
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_cli_toml_array(raw: &str) -> Vec<String> {
    let Some(inner) = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in inner.split(',') {
        if let Some(clean) = sanitize_cli_page_name(item)
            && !out.iter().any(|existing: &String| existing == &clean)
        {
            out.push(clean);
            if out.len() >= 64 {
                break;
            }
        }
    }
    out
}

fn read_cli_vault_settings(vault_root: &Path) -> CliVaultSettings {
    let mut settings = CliVaultSettings {
        pages_dir: "pages".to_owned(),
        journals_dir: "journals".to_owned(),
        is_org: false,
        default_home: None,
        favorites: Vec::new(),
    };
    let overlay = vault_root.join(".srx").join("logseq.toml");
    let Ok(bytes) = read_regular_capped(&overlay, 64 * 1024, "logseq.toml") else {
        return settings;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return settings;
    };
    let mut in_outliner = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_outliner = line == "[outliner]";
            continue;
        }
        if !in_outliner {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key == "favorites" {
            settings.favorites = parse_cli_toml_array(v);
            continue;
        }
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if val.is_empty()
            || val.contains("..")
            || val.contains('\\')
            || val.chars().any(char::is_control)
        {
            continue;
        }
        match key {
            "pages_directory" => settings.pages_dir = val.trim_matches('/').to_owned(),
            "journals_directory" => settings.journals_dir = val.trim_matches('/').to_owned(),
            "preferred_format" => settings.is_org = val.eq_ignore_ascii_case("org"),
            "default_home" => settings.default_home = sanitize_cli_page_name(val),
            _ => {}
        }
    }
    settings
}

fn read_cli_vault_dirs(vault_root: &Path) -> (String, String, bool) {
    let s = read_cli_vault_settings(vault_root);
    (s.pages_dir, s.journals_dir, s.is_org)
}

fn toggle_cli_vault_favorite(vault_root: &Path, slug: &str) -> Result<(bool, Vec<String>), String> {
    let clean = sanitize_cli_page_name(slug)
        .ok_or_else(|| format!("invalid favorite page name: '{slug}'"))?;
    let srx_dir = vault_root.join(".srx");
    match std::fs::symlink_metadata(&srx_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err("refusing non-directory or symlink .srx path".to_owned());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&srx_dir).map_err(|err| format!("create .srx failed: {err}"))?;
        }
        Err(e) => return Err(format!("stat .srx failed: {e}")),
    }
    let cfg_path = srx_dir.join("logseq.toml");
    let existing = match std::fs::symlink_metadata(&cfg_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing non-regular or symlink .srx/logseq.toml".to_owned());
            }
            let bytes = read_regular_capped(&cfg_path, 64 * 1024, "logseq.toml")?;
            String::from_utf8(bytes).map_err(|e| format!("invalid utf-8 in logseq.toml: {e}"))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("stat logseq.toml failed: {e}")),
    };

    let mut next_favs = read_cli_vault_settings(vault_root).favorites;
    let added = if let Some(pos) = next_favs
        .iter()
        .position(|f| f.eq_ignore_ascii_case(&clean))
    {
        next_favs.remove(pos);
        false
    } else {
        if next_favs.len() >= 64 {
            return Err("favorites limit (64) reached".to_owned());
        }
        next_favs.push(clean);
        true
    };

    let fav_line = format!(
        "favorites = [{}]",
        next_favs
            .iter()
            .map(|f| {
                let escaped = f.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\"")
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut out_lines: Vec<String> = Vec::new();
    let mut seen_outliner = false;
    let mut in_outliner = false;
    let mut replaced = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_outliner && !replaced {
                out_lines.push(fav_line.clone());
                replaced = true;
            }
            in_outliner = trimmed == "[outliner]";
            if in_outliner {
                seen_outliner = true;
            }
            out_lines.push(line.to_owned());
            continue;
        }
        if in_outliner {
            let key = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_once('=')
                .map(|(k, _)| k.trim());
            if key == Some("favorites") {
                if !replaced {
                    out_lines.push(fav_line.clone());
                    replaced = true;
                }
                continue;
            }
        }
        out_lines.push(line.to_owned());
    }
    if in_outliner && !replaced {
        out_lines.push(fav_line.clone());
    }
    if !seen_outliner {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(String::is_empty) {
            out_lines.push(String::new());
        }
        out_lines.push("[outliner]".to_owned());
        out_lines.push(fav_line);
    }
    let mut rendered = out_lines.join("\n");
    rendered.push('\n');

    let tmp_name = format!(
        ".logseq.toml.tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = srx_dir.join(tmp_name);
    std::fs::write(&tmp_path, rendered.as_bytes())
        .map_err(|e| format!("write temp logseq.toml failed: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp_path, &cfg_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename logseq.toml failed: {e}"));
    }
    Ok((added, next_favs))
}

fn journal_rel_path_for_vault(
    vault_root: Option<&Path>,
    date_override: Option<&str>,
) -> Result<String, String> {
    let (journals_dir, ext) = match vault_root {
        Some(root) => {
            let (_, j, is_org) = read_cli_vault_dirs(root);
            (j, if is_org { "org" } else { "md" })
        }
        None => ("journals".to_owned(), "md"),
    };
    let now_local_secs = || {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        secs.saturating_add(local_tz_offset_secs())
    };
    if let Some(raw) = date_override {
        let lower = raw.trim().to_ascii_lowercase();
        let delta = match lower.as_str() {
            "today" => Some(0i64),
            "yesterday" => Some(-1i64),
            "tomorrow" => Some(1i64),
            _ => None,
        };
        if let Some(d_off) = delta {
            let shifted = now_local_secs().saturating_add(d_off * 86_400).max(0) as u64;
            let (y, m, d) = unix_secs_to_utc_ymd(shifted);
            return Ok(format!("{journals_dir}/{y:04}_{m:02}_{d:02}.{ext}"));
        }
        let normalized = raw.trim().replace('-', "_");
        let parts: Vec<&str> = normalized.split('_').collect();
        if parts.len() != 3
            || parts[0].len() != 4
            || parts[1].len() != 2
            || parts[2].len() != 2
            || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!(
                "invalid --date '{raw}'; expected today|yesterday|tomorrow|YYYY-MM-DD|YYYY_MM_DD"
            ));
        }
        return Ok(format!("{journals_dir}/{normalized}.{ext}"));
    }
    let local_secs = now_local_secs().max(0) as u64;
    let (y, m, d) = unix_secs_to_utc_ymd(local_secs);
    Ok(format!("{journals_dir}/{y:04}_{m:02}_{d:02}.{ext}"))
}

/// Formats `journals/YYYY_MM_DD.md` for an explicit date or current local day (UTC fallback).
#[cfg(test)]
pub fn journal_rel_path(date_override: Option<&str>) -> Result<String, String> {
    journal_rel_path_for_vault(None, date_override)
}

fn is_marked_vault(root: &Path) -> bool {
    std::fs::symlink_metadata(root.join(".srx").join("vault.toml"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        || std::fs::symlink_metadata(root.join("logseq").join("config.edn"))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn emit_json_or_text<T: serde::Serialize>(resp: &T, json: bool, human: &str) -> Result<(), String> {
    let val = serde_json::to_value(resp).map_err(|e| e.to_string())?;
    print_or_json(&val, json, human)
}

/// Executes `srx journal`.
pub fn cmd_journal(action: JournalAction, global_json: bool) -> Result<ExitCode, String> {
    match action {
        JournalAction::Open {
            vault,
            date,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let rel = journal_rel_path_for_vault(Some(&root), date.as_deref())?;
            let marked = is_marked_vault(&root);
            let status = if marked {
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let req = GraphStatusReq {
                    vault_root: root.to_string_lossy().into_owned(),
                };
                Some(
                    rpc_call_structured::<_, GraphStatusResp>(
                        &dir,
                        SocketPlane::Client,
                        CMD_GRAPH_STATUS,
                        &req,
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let target = root.join(&rel);
            let content = match std::fs::symlink_metadata(&target) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    let bytes = read_regular_capped(&target, MAX_OUTLINER_FILE_BYTES, &rel)?;
                    Some(String::from_utf8_lossy(&bytes).into_owned())
                }
                Ok(_) => return Err(format!("journal path is not a regular file: {rel}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("stat {rel}: {e}")),
            };
            let payload = serde_json::json!({
                "vault_root": root.to_string_lossy(),
                "journal_rel_path": rel,
                "vault_marked": marked,
                "exists": content.is_some(),
                "content": content,
                "graph_status": status,
            });
            let human = match payload["content"].as_str() {
                Some(body) if !body.is_empty() => format!(
                    "journal: {} (vault_marked={marked})\n{body}",
                    payload["journal_rel_path"].as_str().unwrap_or("")
                ),
                _ => format!(
                    "journal: {} (vault_marked={marked})",
                    payload["journal_rel_path"].as_str().unwrap_or("")
                ),
            };
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        JournalAction::Append {
            text,
            vault,
            date,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let rel = journal_rel_path_for_vault(Some(&root), date.as_deref())?;
            let target = root.join(&rel);
            let current_bytes = match std::fs::symlink_metadata(&target) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    read_regular_capped(&target, MAX_OUTLINER_FILE_BYTES, &rel)?
                }
                Ok(_) => return Err(format!("journal path is not a regular file: {rel}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(format!("stat {rel}: {e}")),
            };
            let expected_blake3 = *blake3::hash(&current_bytes).as_bytes();
            let end_byte = current_bytes.len() as u64;
            let prefix = if current_bytes.is_empty() || current_bytes.ends_with(b"\n") {
                ""
            } else {
                "\n"
            };
            let replacement = format!("{prefix}- {text}\n");
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let req = OutlinerPatchFileReq {
                vault_root: root.to_string_lossy().into_owned(),
                rel_path: rel.clone(),
                expected_blake3,
                edits: vec![OutlinerPatchOp {
                    start_byte: end_byte,
                    end_byte,
                    replacement,
                }],
            };
            let resp: OutlinerPatchFileResp =
                rpc_call_structured(&dir, SocketPlane::Client, CMD_OUTLINER_PATCH_FILE, &req)
                    .map_err(|e| e.to_string())?;
            let human = if resp.conflict {
                format!("journal append conflict on {rel}: reload and retry")
            } else if let Some(diag) = resp.diagnostic.as_deref() {
                format!("journal append paused on {rel}: {diag}")
            } else {
                format!("journal appended to {rel} ({} bytes)", resp.bytes_written)
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

#[derive(Debug, Clone)]
struct CliTemplate {
    name: String,
    include_parent: bool,
    lines: Vec<(usize, String)>,
}

fn expand_cli_template_placeholders(body: &str, today_secs: u64) -> String {
    let fmt_day = |delta_days: i64| -> String {
        let shifted = (today_secs as i64)
            .saturating_add(delta_days.saturating_mul(86_400))
            .max(0) as u64;
        let (y, m, d) = unix_secs_to_utc_ymd(shifted);
        format!("[[{y:04}-{m:02}-{d:02}]]")
    };
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(open) = rest.find("<%") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("%>") else {
            out.push_str(&rest[open..]);
            return out;
        };
        match after[..close].trim().to_ascii_lowercase().as_str() {
            "today" => out.push_str(&fmt_day(0)),
            "tomorrow" => out.push_str(&fmt_day(1)),
            "yesterday" => out.push_str(&fmt_day(-1)),
            _ => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

fn parse_cli_block_line(line: &str, is_org: bool) -> Option<(usize, &str)> {
    if is_org {
        let stars = line.bytes().take_while(|&b| b == b'*').count();
        if stars > 0 && stars <= 16 && line.as_bytes().get(stars) == Some(&b' ') {
            return Some((stars - 1, &line[stars + 1..]));
        }
        return None;
    }
    let indent = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let rest = &line[indent..];
    let body = rest
        .strip_prefix("- ")
        .or_else(|| rest.strip_prefix("* "))?;
    Some((indent / 2, body))
}

fn extract_cli_templates(text: &str, is_org: bool) -> Vec<CliTemplate> {
    struct RawBlock<'a> {
        depth: usize,
        body: &'a str,
        template_name: Option<String>,
        include_parent: bool,
    }
    let mut blocks: Vec<RawBlock<'_>> = Vec::new();
    for raw in text.lines() {
        let no_cr = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some((depth, body)) = parse_cli_block_line(no_cr, is_org) {
            blocks.push(RawBlock {
                depth,
                body,
                template_name: None,
                include_parent: true,
            });
            continue;
        }
        let trimmed = no_cr.trim();
        if let Some(last) = blocks.last_mut() {
            if let Some(val) = trimmed.strip_prefix("template::") {
                let name = val.trim();
                if !name.is_empty() && name.chars().count() <= 128 {
                    last.template_name = Some(name.to_owned());
                }
            } else if let Some(val) = trimmed.strip_prefix("template-including-parent::")
                && val.trim().eq_ignore_ascii_case("false")
            {
                last.include_parent = false;
            }
        }
    }
    let mut out = Vec::new();
    for (idx, blk) in blocks.iter().enumerate() {
        let Some(name) = blk.template_name.as_ref() else {
            continue;
        };
        let mut lines = Vec::new();
        if blk.include_parent {
            lines.push((0usize, blk.body.trim().to_owned()));
        }
        for child in blocks.iter().skip(idx + 1).take(63) {
            if child.depth <= blk.depth {
                break;
            }
            let raw_rel = child.depth - blk.depth;
            let rel = if blk.include_parent {
                raw_rel
            } else {
                raw_rel.saturating_sub(1)
            };
            lines.push((rel, child.body.trim().to_owned()));
        }
        if !lines.is_empty() {
            out.push(CliTemplate {
                name: name.clone(),
                include_parent: blk.include_parent,
                lines,
            });
        }
    }
    out
}

fn insert_cli_template_after_block(
    text: &str,
    is_org: bool,
    target_block: usize,
    tpl: &CliTemplate,
    today_secs: u64,
) -> Option<(u64, u64, String)> {
    let mut offset = 0usize;
    let mut cur_idx = 0usize;
    let mut found_depth: Option<usize> = None;
    let mut insert_at = text.len();
    for seg in text.split_inclusive('\n') {
        let no_nl = seg
            .strip_suffix("\r\n")
            .or_else(|| seg.strip_suffix('\n'))
            .unwrap_or(seg);
        if let Some((depth, _)) = parse_cli_block_line(no_nl, is_org) {
            if let Some(base_d) = found_depth {
                if depth <= base_d {
                    insert_at = offset;
                    break;
                }
            } else if cur_idx == target_block {
                found_depth = Some(depth);
                insert_at = offset + seg.len();
            }
            cur_idx += 1;
        }
        offset += seg.len();
    }
    let base_depth = found_depth?;
    let mut out = String::new();
    if insert_at > 0 && text.as_bytes().get(insert_at - 1) != Some(&b'\n') {
        out.push('\n');
    }
    for (rel_depth, raw_body) in &tpl.lines {
        let expanded = expand_cli_template_placeholders(raw_body, today_secs);
        let depth = base_depth.saturating_add(*rel_depth);
        if is_org {
            let stars = (depth + 1).clamp(1, 16);
            for _ in 0..stars {
                out.push('*');
            }
            out.push(' ');
        } else {
            out.push_str(&"  ".repeat(depth));
            out.push_str("- ");
        }
        out.push_str(&expanded);
        out.push('\n');
    }
    Some((insert_at as u64, insert_at as u64, out))
}

/// Executes `srx notes`.
pub fn cmd_notes(action: NotesAction, global_json: bool) -> Result<ExitCode, String> {
    match action {
        NotesAction::Status {
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphStatusResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_STATUS,
                &GraphStatusReq {
                    vault_root: root.to_string_lossy().into_owned(),
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes status: pages={} blocks={} bullet={} prose={} worker_active={}",
                resp.page_count,
                resp.block_count,
                resp.bullet_page_count,
                resp.prose_page_count,
                resp.worker_active
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::List {
            vault,
            namespace,
            limit,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphPageListResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_PAGE_LIST,
                &GraphPageListReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    namespace_prefix: namespace,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!("notes list: {} page(s)", resp.pages.len());
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Read {
            target,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphResolveRefResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_RESOLVE_REF,
                &GraphResolveRefReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    ref_expr: target,
                    max_depth: 4,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = match &resp.target {
                Some(t) => format!("{} ({}): {}", t.slug, t.rel_path, t.body_redacted),
                None => resp
                    .diagnostic
                    .clone()
                    .unwrap_or_else(|| "reference not found".to_owned()),
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Backlinks {
            slug,
            unlinked,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphBacklinksResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_BACKLINKS,
                &GraphBacklinksReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    target_slug: slug,
                    include_unlinked: unlinked,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!("notes backlinks: {} hit(s)", resp.hits.len());
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Query {
            expr,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphQueryResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_QUERY,
                &GraphQueryReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    query_expr: expr,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = match &resp.diagnostic {
                Some(d) => format!("query diagnostic [{}]: {}", d.code, d.message),
                None => format!("notes query: {} row(s)", resp.rows.len()),
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Datalog {
            expr,
            preset,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let parsed_preset = match preset.as_deref() {
                None => None,
                Some(raw) => Some(match raw.to_ascii_lowercase().as_str() {
                    "table" => DatalogResultPreset::Table,
                    "list" => DatalogResultPreset::List,
                    "compact" => DatalogResultPreset::Compact,
                    "count" => DatalogResultPreset::Count,
                    other => {
                        return Err(format!(
                            "invalid --preset '{other}' (expected table|list|compact|count)"
                        ));
                    }
                }),
            };
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphDatalogQueryResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_DATALOG_QUERY,
                &GraphDatalogQueryReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    query_expr: expr,
                    preset: parsed_preset,
                    limit,
                    cursor: None,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = match &resp.diagnostic {
                Some(d) => format!("datalog diagnostic [{}]: {}", d.code, d.message),
                None => format!(
                    "notes datalog: {} total, {} returned (strata={}, joins={}, depth={})",
                    resp.total_count,
                    resp.rows.len(),
                    resp.strata_used,
                    resp.joins_used,
                    resp.recursive_depth
                ),
            };
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Reindex {
            path,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let digest = match std::fs::symlink_metadata(&full) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
                    let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
                    *blake3::hash(&bytes).as_bytes()
                }
                Ok(_) => return Err(format!("reindex target is not a regular file: {path}")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => [0u8; 32],
                Err(e) => return Err(format!("stat {path}: {e}")),
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphReindexPathResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_REINDEX_PATH,
                &GraphReindexPathReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3: digest,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes reindex {path}: blocks={} links={} props={} removed={} rev={}",
                resp.blocks_indexed,
                resp.links_indexed,
                resp.props_indexed,
                resp.removed,
                resp.graph_rev
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::ToggleTask {
            path,
            block_idx,
            later_now,
            vault,
            state_dir,
            json,
        } => {
            if !srx_policy::is_safe_vault_rel_path(&path) {
                return Err(format!("unsafe vault relative path: {path}"));
            }
            let root = resolve_vault_root(vault)?;
            let full = root.join(&path);
            let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, &path)?;
            let text =
                String::from_utf8(bytes).map_err(|_| format!("{path} must be valid UTF-8"))?;
            let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
            let Some(patch_op) = compute_cli_toggle_task_op(&text, block_idx, later_now) else {
                return Err(format!(
                    "bullet block index {block_idx} not found in {path}"
                ));
            };
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerPatchFileResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_OUTLINER_PATCH_FILE,
                &OutlinerPatchFileReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    rel_path: path.clone(),
                    expected_blake3,
                    edits: vec![patch_op],
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes toggle-task {path}#{block_idx}: conflict={} bytes={}",
                resp.conflict, resp.bytes_written
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Rename {
            path,
            new_title,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let req = build_cli_rename_page_req(&root, &path, &new_title)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: OutlinerRenamePageResp =
                rpc_call_structured(&dir, SocketPlane::Client, CMD_OUTLINER_RENAME_PAGE, &req)
                    .map_err(|e| e.to_string())?;
            let human = format!(
                "notes rename {path} -> {}: conflict={} updated_files={}",
                resp.new_rel_path, resp.conflict, resp.updated_files
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(if resp.conflict || resp.diagnostic.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        NotesAction::Whiteboard { action } => match action {
            WhiteboardCliAction::Load {
                slug,
                vault,
                state_dir,
                json,
            } => {
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: WhiteboardLoadResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_LOAD,
                    &WhiteboardLoadReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "whiteboard {}: exists={} bytes={}",
                    resp.rel_path,
                    resp.exists,
                    resp.yaml_body.len()
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            WhiteboardCliAction::Add {
                slug,
                kind,
                label,
                target,
                vault,
                state_dir,
                json,
            } => {
                let parsed_kind = srx_kit::WhiteboardShapeKind::parse(&kind)?;
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let current: WhiteboardLoadResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_LOAD,
                    &WhiteboardLoadReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug: slug.clone(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let mut doc = if current.exists {
                    srx_kit::parse_whiteboard_yaml(&current.yaml_body)?
                } else {
                    srx_kit::WhiteboardDocument {
                        version: 1,
                        title: slug.clone(),
                        shapes: Vec::new(),
                    }
                };
                let idx = doc.shapes.len() + 1;
                doc.shapes.push(srx_kit::WhiteboardShape {
                    id: format!("s{idx}"),
                    kind: parsed_kind,
                    x_bp: u16::try_from(500 + ((idx - 1) % 5) * 1800).unwrap_or(8_500),
                    y_bp: u16::try_from(500 + ((idx - 1) / 5) * 1400).unwrap_or(8_500),
                    w_bp: 1_600,
                    h_bp: 900,
                    label,
                    target,
                    from_id: None,
                    to_id: None,
                    color: None,
                });
                let yaml_body = srx_kit::render_whiteboard_yaml(&doc)?;
                let resp: WhiteboardPatchResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_PATCH,
                    &WhiteboardPatchReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug,
                        expected_blake3: current.blake3,
                        yaml_body,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "whiteboard {}: shapes={} conflict={} secret_blocked={}",
                    resp.rel_path, resp.shape_count, resp.conflict, resp.secret_blocked
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(if resp.conflict || resp.secret_blocked {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                })
            }
            WhiteboardCliAction::ImportEdn {
                file,
                slug,
                vault,
                state_dir,
                json,
            } => {
                let bytes =
                    read_regular_capped(&file, srx_kit::MAX_WHITEBOARD_BYTES, "whiteboard EDN")?;
                let raw = String::from_utf8(bytes)
                    .map_err(|_| "EDN whiteboard file must be valid UTF-8".to_owned())?;
                let (doc, warnings) = srx_kit::import_logseq_edn_whiteboard(&slug, &raw)?;
                let yaml_body = srx_kit::render_whiteboard_yaml(&doc)?;
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let current: WhiteboardLoadResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_LOAD,
                    &WhiteboardLoadReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug: slug.clone(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let resp: WhiteboardPatchResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_WHITEBOARD_PATCH,
                    &WhiteboardPatchReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        slug,
                        expected_blake3: current.blake3,
                        yaml_body,
                    },
                )
                .map_err(|e| e.to_string())?;
                let payload = serde_json::json!({
                    "patch": resp,
                    "warnings": warnings,
                });
                let human = format!(
                    "whiteboard import-edn: {} shapes={} warnings={}",
                    payload["patch"]["rel_path"].as_str().unwrap_or(""),
                    payload["patch"]["shape_count"].as_u64().unwrap_or(0),
                    warnings.len()
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        NotesAction::Pdf { action } => match action {
            PdfCliAction::List {
                stem,
                vault,
                state_dir,
                json,
            } => {
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: PdfAnnotationListResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_PDF_ANNOTATION_LIST,
                    &PdfAnnotationListReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        pdf_stem: stem,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "pdf {}: exists={} bytes={}",
                    resp.rel_path,
                    resp.exists,
                    resp.yaml_body.len()
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            PdfCliAction::Add {
                stem,
                page,
                kind,
                note,
                vault,
                state_dir,
                json,
            } => {
                let parsed_kind = srx_kit::PdfAnnotKind::parse(&kind)?;
                let root = resolve_vault_root(vault)?;
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let current: PdfAnnotationListResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_PDF_ANNOTATION_LIST,
                    &PdfAnnotationListReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        pdf_stem: stem.clone(),
                    },
                )
                .map_err(|e| e.to_string())?;
                let mut sidecar = if current.exists {
                    srx_kit::parse_pdf_annot_yaml(&current.yaml_body)?
                } else {
                    srx_kit::PdfAnnotationSidecar {
                        version: 1,
                        pdf_stem: stem.clone(),
                        annotations: Vec::new(),
                    }
                };
                let idx = sidecar.annotations.len() + 1;
                let color = match parsed_kind {
                    srx_kit::PdfAnnotKind::Highlight => "#f5c542",
                    srx_kit::PdfAnnotKind::StickyNote => "#4aa3ff",
                    srx_kit::PdfAnnotKind::InkStroke => "#ff6b6b",
                };
                sidecar.annotations.push(srx_kit::PdfAnnotation {
                    id: format!("a{idx}"),
                    page: page.max(1),
                    kind: parsed_kind,
                    x_bp: 1_000,
                    y_bp: u16::try_from(1_000 + ((idx - 1) % 8) * 900).unwrap_or(8_200),
                    w_bp: 3_000,
                    h_bp: 500,
                    color: color.to_owned(),
                    note_redacted: note,
                    quote_redacted: None,
                    block_uuid: None,
                });
                let yaml_body = srx_kit::render_pdf_annot_yaml(&sidecar)?;
                let resp: PdfAnnotationUpsertResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_PDF_ANNOTATION_UPSERT,
                    &PdfAnnotationUpsertReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        pdf_stem: stem,
                        expected_blake3: current.blake3,
                        yaml_body,
                    },
                )
                .map_err(|e| e.to_string())?;
                let human = format!(
                    "pdf {}: annotations={} conflict={} secret_blocked={}",
                    resp.rel_path, resp.annotation_count, resp.conflict, resp.secret_blocked
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
                Ok(if resp.conflict || resp.secret_blocked {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                })
            }
        },
        NotesAction::Neighbors {
            slug,
            depth,
            limit,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphNeighborsResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_NEIGHBORS,
                &GraphNeighborsReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    center_slug: slug,
                    depth,
                    cursor: None,
                    limit,
                },
            )
            .map_err(|e| e.to_string())?;
            let human = format!(
                "notes neighbors: {} node(s), {} edge(s)",
                resp.nodes.len(),
                resp.edges.len()
            );
            emit_json_or_text(&resp, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Srs { action } => {
            let now_epoch_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            match action {
                SrsCliAction::Due {
                    limit,
                    vault,
                    state_dir,
                    json,
                } => {
                    let root = resolve_vault_root(vault)?;
                    let dir = state_dir.unwrap_or_else(default_state_dir);
                    let resp: SrsDueListResp = rpc_call_structured(
                        &dir,
                        SocketPlane::Client,
                        CMD_SRS_DUE_LIST,
                        &SrsDueListReq {
                            vault_root: root.to_string_lossy().into_owned(),
                            now_epoch_s,
                            limit,
                            cursor: None,
                        },
                    )
                    .map_err(|e| e.to_string())?;
                    let human = format!(
                        "notes srs due: {} total, {} returned",
                        resp.due_total,
                        resp.cards.len()
                    );
                    emit_json_or_text(&resp, json || global_json, &human)?;
                    Ok(ExitCode::SUCCESS)
                }
                SrsCliAction::Review {
                    block_id,
                    rating,
                    vault,
                    state_dir,
                    json,
                } => {
                    let parsed_rating = match rating.to_ascii_lowercase().as_str() {
                        "again" => SrsRating::Again,
                        "hard" => SrsRating::Hard,
                        "good" => SrsRating::Good,
                        "easy" => SrsRating::Easy,
                        other => {
                            return Err(format!(
                                "invalid rating '{other}' (expected again|hard|good|easy)"
                            ));
                        }
                    };
                    let root = resolve_vault_root(vault)?;
                    let dir = state_dir.unwrap_or_else(default_state_dir);
                    let resp: SrsRecordReviewResp = rpc_call_structured(
                        &dir,
                        SocketPlane::Client,
                        CMD_SRS_RECORD_REVIEW,
                        &SrsRecordReviewReq {
                            vault_root: root.to_string_lossy().into_owned(),
                            block_id,
                            rating: parsed_rating,
                            now_epoch_s,
                        },
                    )
                    .map_err(|e| e.to_string())?;
                    let human = format!(
                        "notes srs review: block={} ease_bp={} interval_days={} reps={}",
                        resp.card.block_id,
                        resp.card.ease_bp,
                        resp.card.interval_days,
                        resp.card.repetitions
                    );
                    emit_json_or_text(&resp, json || global_json, &human)?;
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        NotesAction::Graph {
            max_nodes,
            max_edges,
            iterations,
            svg,
            vault,
            state_dir,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let dir = state_dir.unwrap_or_else(default_state_dir);
            let resp: GraphForceLayoutResp = rpc_call_structured(
                &dir,
                SocketPlane::Client,
                CMD_GRAPH_FORCE_LAYOUT,
                &GraphForceLayoutReq {
                    vault_root: root.to_string_lossy().into_owned(),
                    max_nodes,
                    max_edges,
                    iterations,
                },
            )
            .map_err(|e| e.to_string())?;
            if svg && !(json || global_json) {
                println!("{}", srx_kit::render_force_graph_svg(&resp, 960, 640));
            } else {
                let human = format!(
                    "notes graph: {} node(s), {} edge(s), {} iter(s), truncated={}",
                    resp.nodes.len(),
                    resp.edges.len(),
                    resp.iterations_run,
                    resp.truncated
                );
                emit_json_or_text(&resp, json || global_json, &human)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Template { action } => match action {
            TemplateAction::List { vault, json } => {
                let root = resolve_vault_root(vault)?;
                let (pages_dir, journals_dir, _) = read_cli_vault_dirs(&root);
                let mut rows = Vec::new();
                for dir_name in [pages_dir, journals_dir] {
                    let abs_dir = root.join(&dir_name);
                    let Ok(entries) = std::fs::read_dir(&abs_dir) else {
                        continue;
                    };
                    for entry in entries.flatten().take(128) {
                        let path = entry.path();
                        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                            continue;
                        };
                        if !fname.ends_with(".md") && !fname.ends_with(".org") {
                            continue;
                        }
                        let rel = format!("{dir_name}/{fname}");
                        let Ok(bytes) = read_regular_capped(&path, MAX_OUTLINER_FILE_BYTES, &rel)
                        else {
                            continue;
                        };
                        let text = String::from_utf8_lossy(&bytes);
                        let is_org = fname.ends_with(".org");
                        for tpl in extract_cli_templates(&text, is_org) {
                            rows.push(serde_json::json!({
                                "name": tpl.name,
                                "rel_path": rel,
                                "include_parent": tpl.include_parent,
                                "lines": tpl.lines.len(),
                            }));
                        }
                    }
                }
                rows.sort_by(|a, b| {
                    a["name"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .cmp(&b["name"].as_str().unwrap_or("").to_ascii_lowercase())
                });
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "templates": rows,
                });
                let human = format!(
                    "templates: {}",
                    payload["templates"].as_array().map_or(0, Vec::len)
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            TemplateAction::Apply {
                name,
                path,
                block,
                vault,
                state_dir,
                json,
            } => {
                if !srx_policy::is_safe_vault_rel_path(&path) {
                    return Err(format!("unsafe vault relative path: {path}"));
                }
                let root = resolve_vault_root(vault)?;
                let target = root.join(&path);
                let current_bytes = read_regular_capped(&target, MAX_OUTLINER_FILE_BYTES, &path)?;
                let current = String::from_utf8(current_bytes.clone())
                    .map_err(|_| format!("{path} must be valid UTF-8"))?;
                let expected_blake3 = *blake3::hash(&current_bytes).as_bytes();
                let target_is_org = path.ends_with(".org");
                let needle = name.trim();
                let mut found = extract_cli_templates(&current, target_is_org)
                    .into_iter()
                    .find(|t| t.name.eq_ignore_ascii_case(needle));
                if found.is_none() {
                    let (pages_dir, journals_dir, _) = read_cli_vault_dirs(&root);
                    for dir_name in [pages_dir, journals_dir] {
                        let abs_dir = root.join(&dir_name);
                        let Ok(entries) = std::fs::read_dir(&abs_dir) else {
                            continue;
                        };
                        for entry in entries.flatten().take(128) {
                            let ep = entry.path();
                            let Some(fname) = ep.file_name().and_then(|n| n.to_str()) else {
                                continue;
                            };
                            if !fname.ends_with(".md") && !fname.ends_with(".org") {
                                continue;
                            }
                            let rel = format!("{dir_name}/{fname}");
                            let Ok(bytes) = read_regular_capped(&ep, MAX_OUTLINER_FILE_BYTES, &rel)
                            else {
                                continue;
                            };
                            let text = String::from_utf8_lossy(&bytes);
                            if let Some(tpl) = extract_cli_templates(&text, fname.ends_with(".org"))
                                .into_iter()
                                .find(|t| t.name.eq_ignore_ascii_case(needle))
                            {
                                found = Some(tpl);
                                break;
                            }
                        }
                        if found.is_some() {
                            break;
                        }
                    }
                }
                let Some(tpl) = found else {
                    return Err(format!("template '{needle}' not found"));
                };
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let line_count = tpl.lines.len();
                let (start_byte, end_byte, replacement) =
                    insert_cli_template_after_block(&current, target_is_org, block, &tpl, secs)
                        .ok_or_else(|| "cannot insert template at requested block".to_owned())?;
                if matches!(
                    srx_policy::SecretMatcher::scan(
                        &srx_policy::LinearSecretMatcher::default(),
                        replacement.as_bytes()
                    ),
                    srx_policy::ScrubStatus::SecretFound { .. }
                ) {
                    return Err("template output blocked: secret detected".to_owned());
                }
                let dir = state_dir.unwrap_or_else(default_state_dir);
                let resp: OutlinerPatchFileResp = rpc_call_structured(
                    &dir,
                    SocketPlane::Client,
                    CMD_OUTLINER_PATCH_FILE,
                    &OutlinerPatchFileReq {
                        vault_root: root.to_string_lossy().into_owned(),
                        rel_path: path.clone(),
                        expected_blake3,
                        edits: vec![OutlinerPatchOp {
                            start_byte,
                            end_byte,
                            replacement,
                        }],
                    },
                )
                .map_err(|e| e.to_string())?;
                let payload = serde_json::json!({
                    "template": tpl.name,
                    "rel_path": path,
                    "lines_inserted": line_count,
                    "bytes_written": resp.bytes_written,
                    "conflict": resp.conflict,
                    "diagnostic": resp.diagnostic,
                });
                let human = format!(
                    "template '{}' applied to {} ({line_count} lines, conflict={})",
                    tpl.name, path, resp.conflict
                );
                print_or_json(&payload, json || global_json, &human)?;
                Ok(if resp.conflict || resp.diagnostic.is_some() {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                })
            }
        },
        NotesAction::Home {
            vault,
            state_dir: _,
            json,
        } => {
            let root = resolve_vault_root(vault)?;
            let settings = read_cli_vault_settings(&root);
            let rel_path = if let Some(ref home) = settings.default_home {
                let slug = home.trim().to_ascii_lowercase().replace('/', "___");
                let primary_ext = if settings.is_org { "org" } else { "md" };
                let alt_ext = if settings.is_org { "md" } else { "org" };
                let c1 = format!("{}/{slug}.{primary_ext}", settings.pages_dir);
                let c2 = format!("{}/{slug}.{alt_ext}", settings.pages_dir);
                if std::fs::symlink_metadata(root.join(&c1))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    c1
                } else if std::fs::symlink_metadata(root.join(&c2))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    c2
                } else {
                    c1
                }
            } else {
                journal_rel_path_for_vault(Some(&root), None)?
            };
            let exists = std::fs::symlink_metadata(root.join(&rel_path))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
            let payload = serde_json::json!({
                "vault_root": root.to_string_lossy(),
                "default_home": settings.default_home,
                "rel_path": rel_path,
                "exists": exists,
            });
            let human = format!("home: {rel_path} (exists={exists})");
            print_or_json(&payload, json || global_json, &human)?;
            Ok(ExitCode::SUCCESS)
        }
        NotesAction::Favorites { action } => match action {
            FavoritesCliAction::List { vault, json } => {
                let root = resolve_vault_root(vault)?;
                let settings = read_cli_vault_settings(&root);
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "favorites": settings.favorites,
                });
                let human = if settings.favorites.is_empty() {
                    "favorites: (none)".to_owned()
                } else {
                    format!("favorites: {}", settings.favorites.join(", "))
                };
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
            FavoritesCliAction::Toggle { slug, vault, json } => {
                let root = resolve_vault_root(vault)?;
                let (added, favorites) = toggle_cli_vault_favorite(&root, &slug)?;
                let payload = serde_json::json!({
                    "vault_root": root.to_string_lossy(),
                    "slug": slug.trim(),
                    "added": added,
                    "favorites": favorites,
                });
                let verb = if added { "added" } else { "removed" };
                let human = format!("favorite {verb}: {}", slug.trim());
                print_or_json(&payload, json || global_json, &human)?;
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn build_cli_rename_page_req(
    vault_root: &Path,
    old_rel_path: &str,
    new_title: &str,
) -> Result<OutlinerRenamePageReq, String> {
    if !srx_policy::is_safe_vault_rel_path(old_rel_path) {
        return Err(format!("unsafe vault relative path: {old_rel_path}"));
    }
    if old_rel_path.starts_with("journals/") {
        return Err("journal pages cannot be renamed".to_owned());
    }
    let is_org = old_rel_path.ends_with(".org");
    if !is_org && !old_rel_path.ends_with(".md") {
        return Err("rename source must end in .md or .org".to_owned());
    }
    let trimmed = sanitize_cli_page_name(new_title)
        .ok_or_else(|| "new page title must be 1..=128 safe characters".to_owned())?;
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("new page title must not contain newlines".to_owned());
    }
    if matches!(
        srx_policy::SecretMatcher::scan(
            &srx_policy::LinearSecretMatcher::default(),
            trimmed.as_bytes(),
        ),
        srx_policy::ScrubStatus::SecretFound { .. }
    ) {
        return Err("secret detected in new page title; rename blocked".to_owned());
    }
    let full = vault_root.join(old_rel_path);
    let bytes = read_regular_capped(&full, MAX_OUTLINER_FILE_BYTES, old_rel_path)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{old_rel_path} must be valid UTF-8"))?;
    let expected_blake3 = *blake3::hash(text.as_bytes()).as_bytes();
    let old_fname = old_rel_path.rsplit('/').next().unwrap_or(old_rel_path);
    let fallback_title = old_fname
        .strip_suffix(".md")
        .or_else(|| old_fname.strip_suffix(".org"))
        .unwrap_or(old_fname)
        .replace("___", "/");
    let old_title = text
        .lines()
        .take(5)
        .find_map(|line| {
            let t = line.trim_start();
            if !is_org && t.len() >= 7 && t[..7].eq_ignore_ascii_case("title::") {
                let v = t[7..].trim();
                (!v.is_empty()).then(|| v.to_owned())
            } else if is_org && t.len() >= 8 && t[..8].eq_ignore_ascii_case("#+TITLE:") {
                let v = t[8..].trim();
                (!v.is_empty()).then(|| v.to_owned())
            } else {
                None
            }
        })
        .unwrap_or(fallback_title);
    let settings = read_cli_vault_settings(vault_root);
    let ext = if is_org { "org" } else { "md" };
    let slug = trimmed.to_ascii_lowercase().replace('/', "___");
    let new_rel_path = format!("{}/{slug}.{ext}", settings.pages_dir.trim_end_matches('/'));
    if !srx_policy::is_safe_vault_rel_path(&new_rel_path) {
        return Err("unsafe destination page path".to_owned());
    }
    Ok(OutlinerRenamePageReq {
        vault_root: vault_root.to_string_lossy().into_owned(),
        old_rel_path: old_rel_path.to_owned(),
        new_rel_path,
        old_title,
        new_title: trimmed,
        expected_blake3,
    })
}

fn compute_cli_toggle_task_op(
    text: &str,
    block_idx: usize,
    later_now: bool,
) -> Option<OutlinerPatchOp> {
    let mut offset = 0usize;
    let mut cur_bullet = 0usize;
    for seg in text.split_inclusive('\n') {
        let no_nl = seg
            .strip_suffix("\r\n")
            .or_else(|| seg.strip_suffix('\n'))
            .unwrap_or(seg);
        let indent_len = no_nl
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let after = &no_nl[indent_len..];
        let marker_len = if after.starts_with("- ") {
            Some(2usize)
        } else {
            let stars = after.bytes().take_while(|&b| b == b'*').count();
            (stars > 0 && after.as_bytes().get(stars) == Some(&b' ')).then_some(stars + 1)
        };
        if let Some(mlen) = marker_len {
            if cur_bullet == block_idx {
                let body_start = offset + indent_len + mlen;
                let rest = &after[mlen..];
                let candidates = [
                    "CANCELLED",
                    "CANCELED",
                    "WAITING",
                    "DOING",
                    "LATER",
                    "TODO",
                    "DONE",
                    "NOW",
                ];
                for kw in candidates {
                    if let Some(tail) = rest.strip_prefix(kw)
                        && (tail.is_empty() || tail.starts_with(' ') || tail.starts_with('\t'))
                    {
                        let next = match (kw, later_now) {
                            ("LATER", _) => "NOW",
                            ("NOW", _) | ("DOING", _) => "DONE",
                            ("DONE", true) | ("CANCELLED" | "CANCELED", true) => "LATER",
                            ("DONE", false) | ("CANCELLED" | "CANCELED", false) => "TODO",
                            ("TODO", _) | ("WAITING", _) => "DOING",
                            _ => "TODO",
                        };
                        return Some(OutlinerPatchOp {
                            start_byte: body_start as u64,
                            end_byte: (body_start + kw.len()) as u64,
                            replacement: next.to_owned(),
                        });
                    }
                }
                let prefix = if later_now { "LATER " } else { "TODO " };
                return Some(OutlinerPatchOp {
                    start_byte: body_start as u64,
                    end_byte: body_start as u64,
                    replacement: prefix.to_owned(),
                });
            }
            cur_bullet += 1;
        }
        offset += seg.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_tz_offset_handles_numeric_named_zones() {
        // Alphabetic standard names keep working.
        assert_eq!(posix_tz_offset_secs("IST-5:30"), 19_800);
        assert_eq!(posix_tz_offset_secs("EST5EDT,M3.2.0,M11.1.0"), -18_000);
        assert_eq!(posix_tz_offset_secs("GMT0"), 0);
        // For a bracketed name, the parser reads the offset field, not the name.
        assert_eq!(posix_tz_offset_secs("<-03>3"), -10_800);
        assert_eq!(posix_tz_offset_secs("<+08>-8"), 28_800);
        assert_eq!(posix_tz_offset_secs("<+0545>-5:45"), 20_700);
        assert_eq!(posix_tz_offset_secs("<-0330>3:30"), -12_600);
    }

    #[test]
    fn utc_date_conversion_and_journal_rel_path_format() {
        assert_eq!(unix_secs_to_utc_ymd(0), (1970, 1, 1));
        assert_eq!(unix_secs_to_utc_ymd(1_766_707_200), (2025, 12, 26));
        assert_eq!(
            journal_rel_path(Some("2026-12-26")).ok().as_deref(),
            Some("journals/2026_12_26.md")
        );
        assert_eq!(
            journal_rel_path(Some("2026_01_05")).ok().as_deref(),
            Some("journals/2026_01_05.md")
        );
        assert!(journal_rel_path(Some("../bad")).is_err());
        assert!(journal_rel_path(Some("2026-1-5")).is_err());
    }

    #[test]
    fn cli_home_and_favorites_toggle_persist_and_run_cmd_notes() {
        let dir = std::env::temp_dir().join(format!("srx-cli-fav-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".srx")).unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::fs::create_dir_all(dir.join("pages")).unwrap_or_else(|e| panic!("mkdir pages: {e}"));
        std::fs::write(dir.join(".srx/vault.toml"), "version = 1\n")
            .unwrap_or_else(|e| panic!("write vault.toml: {e}"));
        std::fs::write(
            dir.join(".srx/logseq.toml"),
            "[outliner]\ndefault_home = \"arch\"\n",
        )
        .unwrap_or_else(|e| panic!("write logseq.toml: {e}"));
        std::fs::write(dir.join("pages/arch.md"), "- Arch\n")
            .unwrap_or_else(|e| panic!("write arch.md: {e}"));

        let settings = read_cli_vault_settings(&dir);
        assert_eq!(settings.default_home.as_deref(), Some("arch"));
        assert!(toggle_cli_vault_favorite(&dir, "../bad").is_err());

        let home_rc = cmd_notes(
            NotesAction::Home {
                vault: Some(dir.clone()),
                state_dir: None,
                json: true,
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd home: {e}"));
        assert_eq!(home_rc, ExitCode::SUCCESS);

        let add_rc = cmd_notes(
            NotesAction::Favorites {
                action: FavoritesCliAction::Toggle {
                    slug: "arch".to_owned(),
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd toggle add: {e}"));
        assert_eq!(add_rc, ExitCode::SUCCESS);

        let raw = std::fs::read_to_string(dir.join(".srx/logseq.toml"))
            .unwrap_or_else(|e| panic!("read logseq.toml: {e}"));
        assert!(raw.contains("default_home = \"arch\""), "{raw}");
        assert!(raw.contains("favorites = [\"arch\"]"), "{raw}");

        let list_rc = cmd_notes(
            NotesAction::Favorites {
                action: FavoritesCliAction::List {
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd list: {e}"));
        assert_eq!(list_rc, ExitCode::SUCCESS);

        let rem_rc = cmd_notes(
            NotesAction::Favorites {
                action: FavoritesCliAction::Toggle {
                    slug: "arch".to_owned(),
                    vault: Some(dir.clone()),
                    json: true,
                },
            },
            false,
        )
        .unwrap_or_else(|e| panic!("cmd toggle remove: {e}"));
        assert_eq!(rem_rc, ExitCode::SUCCESS);
        assert!(read_cli_vault_settings(&dir).favorites.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_toggle_task_handles_canceled_waiting_org_and_later_now() {
        let apply = |src: &str, idx: usize, later_now: bool| {
            let op = compute_cli_toggle_task_op(src, idx, later_now)
                .unwrap_or_else(|| panic!("missing op for {src:?} #{idx}"));
            let mut out = src.to_owned();
            out.replace_range(
                op.start_byte as usize..op.end_byte as usize,
                &op.replacement,
            );
            out
        };
        assert_eq!(apply("- CANCELED Old\n", 0, false), "- TODO Old\n");
        assert_eq!(apply("- CANCELLED Old\n", 0, true), "- LATER Old\n");
        assert_eq!(apply("- WAITING On Bob\n", 0, false), "- DOING On Bob\n");
        assert_eq!(apply("** LATER Plan\n", 0, true), "** NOW Plan\n");
        assert_eq!(apply("** Plain\n", 0, false), "** TODO Plain\n");
    }

    #[test]
    fn build_cli_rename_page_req_handles_md_org_namespaces_and_guards() {
        let dir = std::env::temp_dir().join(format!(
            "srx-cli-rename-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(dir.join("pages"));
        let _ = std::fs::write(dir.join("pages/old.md"), "title:: Old Page\n- Item\n");
        let _ = std::fs::write(dir.join("pages/old.org"), "#+TITLE: Old Org\n* Item\n");

        let md_req = build_cli_rename_page_req(&dir, "pages/old.md", "Project/Spec")
            .unwrap_or_else(|e| panic!("md rename req: {e}"));
        assert_eq!(md_req.old_title, "Old Page");
        assert_eq!(md_req.new_rel_path, "pages/project___spec.md");

        let org_req = build_cli_rename_page_req(&dir, "pages/old.org", "New Org")
            .unwrap_or_else(|e| panic!("org rename req: {e}"));
        assert_eq!(org_req.old_title, "Old Org");
        assert_eq!(org_req.new_rel_path, "pages/new org.org");

        assert!(build_cli_rename_page_req(&dir, "journals/2026_12_29.md", "New").is_err());
        assert!(
            build_cli_rename_page_req(
                &dir,
                "pages/old.md",
                "ghp_123456789012345678901234567890123456"
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
