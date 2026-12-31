pub mod benchmarks;
pub mod cli;
pub mod contain;
pub mod contain_og;
pub mod diagrams;
pub mod error;
pub mod features_page;
#[allow(dead_code)]
#[path = "../../../crates/srx-icons/src/file_icons.rs"]
pub(crate) mod file_icons;
pub mod highlight;
pub mod http;
pub mod ingest;
pub mod installers;
#[allow(dead_code)]
#[path = "../../../crates/srx-icons/src/ir.rs"]
pub(crate) mod ir;
pub mod learn;
pub mod learn_narratives;
pub mod manifest;
pub mod markdown;
pub mod nx;
pub mod og_card;
pub mod pages;
pub mod pages_deploy;
pub mod proofs;
pub mod replay;
pub mod routes;
pub mod showcase;
pub mod theme;
#[allow(dead_code)]
#[path = "../../../crates/srx-icons/src/trinity_vectors.rs"]
pub(crate) mod trinity_vectors;
#[allow(dead_code)]
#[path = "../../../crates/srx-icons/src/ui_icons.rs"]
pub(crate) mod ui_icons;
pub mod verify;
pub mod webfont;

use crate::cli::{BuildOptions, CheckOptions};
use crate::error::SiteError;
use crate::ingest::{SUBTRACK_DEFS, ingest_repo};
use crate::learn::validate_tracks_and_scenarios;
use crate::manifest::{BuildManifest, CssAssetEntry, resolve_git_sha};
use crate::routes::{UrlResolver, emit_site};
use crate::theme::{prune_unreferenced_brand_assets, sha256_hex12, write_theme_and_assets};
use srx_research::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_ASSET_HASH_DEPTH: usize = 32;
pub(crate) const MAX_ASSET_HASH_ENTRIES: usize = 16_384;
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) const MAX_CMD_STDOUT_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_CMD_STDERR_BYTES: usize = 64 * 1024;
pub(crate) const GIT_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(crate) struct BoundedCommandOutput {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    #[allow(dead_code)]
    pub(crate) stderr: Vec<u8>,
}

pub(crate) enum BoundedCommandError {
    Spawn(std::io::Error),
    StdinWrite(std::io::Error),
    TimedOut,
    Io(String),
}

impl std::fmt::Display for BoundedCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "{e}"),
            Self::StdinWrite(e) => write!(f, "stdin write failed: {e}"),
            Self::TimedOut => write!(f, "command timed out"),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub(crate) fn run_command_bounded(
    cmd: &mut Command,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, BoundedCommandError> {
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(BoundedCommandError::Spawn)?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io("stdout pipe missing".to_owned()));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(BoundedCommandError::Io("stderr pipe missing".to_owned()));
    };

    let stdin_handle = match (stdin_bytes, child.stdin.take()) {
        (Some(bytes), Some(mut stdin_pipe)) => {
            let owned = bytes.to_vec();
            Some(std::thread::spawn(move || {
                let res = stdin_pipe.write_all(&owned);
                drop(stdin_pipe);
                res
            }))
        }
        (Some(_), None) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(BoundedCommandError::Io("stdin pipe missing".to_owned()));
        }
        (None, _) => None,
    };

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_reader(stdout_pipe, max_stdout_bytes));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(BoundedCommandError::TimedOut);
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(BoundedCommandError::Io(e.to_string()));
            }
        }
    };

    let stdin_res = match stdin_handle {
        Some(h) => h
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin writer panicked"))),
        None => Ok(()),
    };
    let stdout_res = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
    let stderr_buf = stderr_handle
        .join()
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    if let Err(e) = stdin_res {
        return Err(BoundedCommandError::StdinWrite(e));
    }
    let stdout_buf = stdout_res.map_err(|e| BoundedCommandError::Io(e.to_string()))?;
    Ok(BoundedCommandOutput {
        status,
        stdout: stdout_buf,
        stderr: stderr_buf,
    })
}

/// Maximum UTF-8 text file size read during site ingestion (`16 MiB`).
pub const MAX_SITE_TEXT_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum binary asset file size read during site builds (`32 MiB`).
pub const MAX_SITE_BINARY_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

pub(crate) fn read_regular_bytes_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, SiteError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SiteError::SecurityViolation(format!(
            "Path '{}' must be a regular non-symlink file.",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(SiteError::SecurityViolation(format!(
            "Opened path '{}' is not a regular file.",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(SiteError::SecurityViolation(format!(
                "Path '{}' changed between stat and open.",
                path.display()
            )));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(SiteError::BudgetExceeded(format!(
            "File '{}' exceeds {max_bytes} byte cap.",
            path.display()
        )));
    }
    Ok(buf)
}

pub(crate) fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, SiteError> {
    let bytes = read_regular_bytes_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| {
        SiteError::InvalidManifest(format!("File '{}' is not valid UTF-8: {e}", path.display()))
    })
}

pub(crate) fn ensure_non_symlink_dir(dir: &Path, label: &str) -> Result<(), SiteError> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{}' must be a regular non-symlink directory.",
            dir.display()
        )));
    }
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "{label} '{}' must be a regular non-symlink directory.",
            dir.display()
        )));
    }
    Ok(())
}

pub(crate) fn write_atomic_no_follow(path: &Path, bytes: &[u8]) -> Result<(), SiteError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SiteError::SecurityViolation(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pmeta = fs::symlink_metadata(parent)?;
    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
        return Err(SiteError::SecurityViolation(format!(
            "Destination directory '{}' must be a regular non-symlink directory.",
            parent.display()
        )));
    }
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("asset");
    let mut created: Option<(std::path::PathBuf, fs::File)> = None;
    for _ in 0..32 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{base}.tmp.{}.{seq}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SiteError::Io(e)),
        }
    }
    let Some((tmp_path, mut file)) = created else {
        return Err(SiteError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "Failed to allocate unique temporary file for atomic write.",
        )));
    };
    let write_res = file.write_all(bytes).and_then(|()| file.flush());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SiteError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SiteError::Io(err));
    }
    Ok(())
}

pub(crate) fn hardened_git_cmd(repo_root: &Path) -> Command {
    #[cfg(windows)]
    const NULL_DEV: &str = "NUL";
    #[cfg(not(windows))]
    const NULL_DEV: &str = "/dev/null";

    let mut cmd = Command::new("git");
    cmd.current_dir(repo_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={NULL_DEV}"),
            "-c",
            "protocol.ext.allow=never",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub manifests: Vec<BuildManifest>,
}

pub fn validate_build_out_dir(repo: &Path, out: &Path) -> Result<(), SiteError> {
    if out.as_os_str().is_empty()
        || out
            .to_string_lossy()
            .chars()
            .any(srx_docgen::is_invisible_or_control)
    {
        return Err(SiteError::CliUsage(
            "Output directory must be non-empty and contain no control or BiDi characters."
                .to_owned(),
        ));
    }
    if out.parent().is_none() {
        return Err(SiteError::CliUsage(
            "Refusing to use filesystem root as output directory.".to_owned(),
        ));
    }
    if out == repo {
        return Err(SiteError::CliUsage(
            "Refusing to overwrite repository root as output directory.".to_owned(),
        ));
    }
    if let (Ok(canon_repo), Ok(canon_out)) = (fs::canonicalize(repo), fs::canonicalize(out))
        && canon_out == canon_repo
    {
        return Err(SiteError::CliUsage(
            "Refusing to overwrite canonical repository root as output directory.".to_owned(),
        ));
    }
    match fs::symlink_metadata(out) {
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            Err(SiteError::CliUsage(format!(
                "Output directory '{}' must be a regular non-symlink directory.",
                out.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SiteError::Io(e)),
    }
}

pub fn build_site(opts: &BuildOptions) -> Result<BuildManifest, SiteError> {
    build_site_with_replay(opts, false)
}

pub fn build_site_with_replay(
    opts: &BuildOptions,
    enable_replay: bool,
) -> Result<BuildManifest, SiteError> {
    crate::cli::validate_origin(&opts.origin)?;
    crate::cli::validate_base_path(&opts.base_path)?;
    crate::cli::validate_cli_path("--repo", &opts.repo)?;
    if let Some(ref p) = opts.release_manifest {
        crate::cli::validate_cli_path("--release-manifest", p)?;
    }
    if let Some(ref p) = opts.bench_receipt {
        crate::cli::validate_cli_path("--bench-receipt", p)?;
    }
    if let Some(ref p) = opts.cagebench_receipt {
        crate::cli::validate_cli_path("--cagebench-receipt", p)?;
    }
    if let Some(ref p) = opts.attack_proof {
        crate::cli::validate_cli_path("--attack-proof", p)?;
    }
    if let Some(ref p) = opts.arcade_dir {
        crate::cli::validate_cli_path("--arcade-dir", p)?;
    }
    if let Some(ref p) = opts.island_dir {
        crate::cli::validate_cli_path("--island-dir", p)?;
    }
    if let Some(ref p) = opts.flagship_dir {
        crate::cli::validate_cli_path("--flagship-dir", p)?;
    }
    if let Some(ref p) = opts.pitch_media_dir {
        crate::cli::validate_cli_path("--pitch-media-dir", p)?;
    }
    if let Some(ref p) = opts.fonts_dir {
        crate::cli::validate_cli_path("--fonts-dir", p)?;
    }
    validate_build_out_dir(&opts.repo, &opts.out)?;

    let data = ingest_repo(
        &opts.repo,
        opts.release_manifest.as_deref(),
        opts.bench_receipt.as_deref(),
        opts.cagebench_receipt.as_deref(),
        opts.attack_proof.as_deref(),
    )?;
    validate_tracks_and_scenarios(&opts.repo, &data.scenarios)?;
    crate::learn_narratives::validate_flagship_narratives(&opts.repo)?;

    if opts.out.exists() {
        fs::remove_dir_all(&opts.out)?;
    }
    fs::create_dir_all(&opts.out)?;

    let tokens_ref = data.facts.tokens.as_ref().and_then(|r| r.as_ref().ok());
    let arcade_integrity = write_theme_and_assets(
        &opts.repo,
        &opts.out,
        tokens_ref,
        opts.target,
        opts.arcade_dir.as_deref(),
        opts.pitch_media_dir.as_deref(),
        opts.fonts_dir.as_deref(),
    )?;
    let (
        feature_catalog_count,
        feature_built_today_count,
        feature_v0_1_0_count,
        feature_staged_count,
        feature_draft_rfc_count,
    ) = if let Some(Ok(cat)) = data.facts.features_catalog.as_ref() {
        let feat_css = crate::features_page::render_features_css(cat);
        crate::theme::write_hashed_css(&opts.out.join("assets"), "features", feat_css.as_bytes())?;
        use srx_docgen::features::CapabilityMaturity;
        (
            cat.capabilities.len(),
            cat.capabilities
                .iter()
                .filter(|c| c.maturity == CapabilityMaturity::BuiltToday)
                .count(),
            cat.capabilities
                .iter()
                .filter(|c| c.maturity == CapabilityMaturity::V010)
                .count(),
            cat.capabilities
                .iter()
                .filter(|c| c.maturity == CapabilityMaturity::Staged)
                .count(),
            cat.capabilities
                .iter()
                .filter(|c| c.maturity == CapabilityMaturity::DraftRfc)
                .count(),
        )
    } else {
        (0, 0, 0, 0, 0)
    };
    let tokens_required = tokens_ref.ok_or_else(|| {
        SiteError::InvalidManifest(
            "build_site requires parsed BrandTokens for contain_og (fail-closed).".to_owned(),
        )
    })?;
    crate::contain_og::write_contain_og_cards(&data.contain_catalog, &opts.out, tokens_required)?;
    crate::contain_og::write_route_og_cards(&opts.out, tokens_required)?;
    crate::contain_og::write_favicons_from_repo(&opts.repo, &opts.out)?;
    let replay_sri = if enable_replay && opts.target == crate::cli::SiteTarget::Website {
        Some(crate::replay::write_replay_asset(&opts.out)?)
    } else {
        None
    };
    let island_assets = if opts.target == crate::cli::SiteTarget::Website
        && let Some(island_dir) = opts.island_dir.as_deref()
    {
        Some(crate::theme::stage_island_assets(island_dir, &opts.out)?)
    } else {
        None
    };
    let flagship_assets = if opts.target == crate::cli::SiteTarget::Website
        && let Some(flagship_dir) = opts.flagship_dir.as_deref()
    {
        Some(crate::theme::stage_flagship_assets(
            flagship_dir,
            &opts.out,
        )?)
    } else {
        None
    };
    let assets_dir = opts.out.join("assets");
    let asset_versions = compute_asset_versions(&assets_dir)?;
    let (css_files, css_assets) = collect_css_assets(&assets_dir)?;
    let resolver = UrlResolver::new(&opts.origin, &opts.base_path)
        .with_asset_versions(asset_versions)
        .with_css_files(css_files)
        .with_arcade_integrity(arcade_integrity.clone())
        .with_replay_sri(replay_sri.clone())
        .with_island_assets(island_assets.clone())
        .with_flagship_assets(flagship_assets.clone());
    let git_sha = resolve_git_sha(&opts.repo);
    let route_count = emit_site(
        &data,
        opts.target,
        opts.mode,
        &resolver,
        &git_sha,
        &opts.out,
    )?;
    prune_unreferenced_brand_assets(&opts.out)?;
    let stats = crate::verify::verify_site_all(
        &opts.repo,
        &opts.out,
        opts.target,
        opts.mode,
        &resolver.base_path,
        arcade_integrity.is_some(),
        replay_sri.is_some(),
        island_assets.is_some(),
        flagship_assets.is_some(),
    )?;

    let scenario_round_count: usize = data.scenarios.iter().map(|s| s.rounds.len()).sum();
    let maturity = data
        .facts
        .narrative
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|n| n.maturity.stage.clone())
        .unwrap_or_else(|| "pre_ga".to_owned());
    let manifest = BuildManifest {
        target: opts.target.as_str().to_owned(),
        maturity,
        git_sha,
        version: data.facts.version,
        mode: opts.mode.as_str().to_owned(),
        origin: resolver.origin,
        base_path: if resolver.base_path.is_empty() {
            "/".to_owned()
        } else {
            resolver.base_path
        },
        route_count,
        dossier_count: data.facts.dossiers.total,
        ledger_source_count: data.ledger.sources.len(),
        paper_count: data.catalog.papers.len(),
        subtrack_count: SUBTRACK_DEFS.len(),
        scenario_round_count,
        js_file_count: stats.js_file_count,
        wasm_file_count: stats.wasm_file_count,
        non_arcade_js_file_count: stats.non_arcade_js_file_count,
        non_arcade_wasm_file_count: stats.non_arcade_wasm_file_count,
        arcade_js_file_count: stats.arcade_js_file_count,
        arcade_wasm_file_count: stats.arcade_wasm_file_count,
        arcade_wasm_gzip_bytes: stats.arcade_wasm_gzip_bytes,
        arcade_boot_js_gzip_bytes: stats.arcade_boot_js_gzip_bytes,
        island_wasm_gzip_bytes: island_assets.as_ref().map(|a| a.wasm_gzip_bytes),
        island_boot_js_gzip_bytes: island_assets.as_ref().map(|a| a.boot_js_gzip_bytes),
        flagship_js_file_count: stats.flagship_js_file_count,
        flagship_wasm_file_count: stats.flagship_wasm_file_count,
        flagship_wasm_gzip_bytes: flagship_assets.as_ref().map(|a| a.wasm_gzip_bytes),
        flagship_boot_js_gzip_bytes: flagship_assets.as_ref().map(|a| a.boot_js_gzip_bytes),
        tools_page_gzip_bytes: stats.tools_page_gzip_bytes,
        features_page_gzip_bytes: stats.features_page_gzip_bytes,
        feature_catalog_count,
        feature_built_today_count,
        feature_v0_1_0_count,
        feature_staged_count,
        feature_draft_rfc_count,
        cli_commands: data.ref_facts.cmds.len(),
        diagnostics: data.ref_facts.diags.len(),
        total_bytes: stats.total_bytes,
        nx_css_sha256: sha256_hex(crate::theme::NX_CSS.as_bytes()),
        tier1_js_bytes: stats.tier1_js_bytes,
        design_system_version: "editorial-v3".to_owned(),
        webfont_mode: "editorial-system".to_owned(),
        webfont_total_bytes: 0,
        css_assets,
        release_manifest_sha256: data.release_manifest.map(|m| m.manifest_sha256),
        bench_receipt_sha256: data.bench_receipt.map(|r| r.receipt_sha256),
        attack_proof_sha256: data.attack_proof.map(|r| r.receipt_sha256),
        broken_link_count: stats.broken_link_count,
    };
    manifest.write_to(&opts.out)?;
    Ok(manifest)
}

fn compute_asset_versions(assets_dir: &Path) -> Result<BTreeMap<String, String>, SiteError> {
    match fs::symlink_metadata(assets_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(SiteError::Io(e)),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SiteError::SecurityViolation(format!(
                "Assets directory '{}' must not be a symlink.",
                assets_dir.display()
            )));
        }
        Ok(meta) if !meta.file_type().is_dir() => return Ok(BTreeMap::new()),
        Ok(_) => {}
    }
    let mut out = BTreeMap::new();
    let mut visited = 0usize;
    collect_asset_hashes(
        assets_dir,
        assets_dir,
        0,
        &mut visited,
        MAX_ASSET_HASH_ENTRIES,
        &mut out,
    )?;
    Ok(out)
}

fn collect_asset_hashes(
    root: &Path,
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    max_entries: usize,
    out: &mut BTreeMap<String, String>,
) -> Result<(), SiteError> {
    if depth > MAX_ASSET_HASH_DEPTH {
        return Err(SiteError::BudgetExceeded(format!(
            "Asset hash walk depth {depth} exceeds limit {MAX_ASSET_HASH_DEPTH}."
        )));
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SiteError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(SiteError::SecurityViolation(format!(
            "Assets directory '{}' must not be a symlink.",
            dir.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for item in fs::read_dir(dir)? {
        let Ok(entry) = item else {
            continue;
        };
        *visited = visited.saturating_add(1);
        if *visited > max_entries {
            return Err(SiteError::BudgetExceeded(format!(
                "Asset hash walk exceeded {max_entries} entries."
            )));
        }
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_asset_hashes(root, &path, depth + 1, visited, max_entries, out)?;
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let key = rel.to_string_lossy().replace('\\', "/");
            let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
            out.insert(key, sha256_hex12(&bytes));
        }
    }
    Ok(())
}

fn collect_css_assets(
    assets_dir: &Path,
) -> Result<(BTreeMap<String, String>, Vec<CssAssetEntry>), SiteError> {
    let mut css_files = BTreeMap::new();
    let mut css_assets = Vec::new();
    if !assets_dir.is_dir() {
        return Ok((css_files, css_assets));
    }
    let mut entries: Vec<_> = fs::read_dir(assets_dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".css") {
            continue;
        }
        let bytes = read_regular_bytes_capped(&path, MAX_SITE_BINARY_FILE_BYTES)?;
        let sha256 = sha256_hex(&bytes);
        let gzip_bytes = crate::verify::deterministic_gzip_len(&bytes)? as u64;
        if let Some(unhashed) = crate::theme::unhashed_css_key(name) {
            css_files.insert(unhashed, name.to_owned());
        }
        css_assets.push(CssAssetEntry {
            path: format!("assets/{name}"),
            raw_bytes: bytes.len() as u64,
            gzip_bytes,
            sha256,
        });
    }
    css_assets.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((css_files, css_assets))
}

pub fn check_site(opts: &CheckOptions) -> Result<CheckReport, SiteError> {
    check_site_with_replay(opts, false)
}

pub fn check_site_with_replay(
    opts: &CheckOptions,
    enable_replay: bool,
) -> Result<CheckReport, SiteError> {
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut manifests = Vec::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for target in &opts.verify_targets {
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let owned_temp;
        let out_dir = match &opts.out {
            Some(base) => base.join(target.as_str()),
            None => {
                owned_temp = std::env::temp_dir().join(format!(
                    "srx-site-check-{}-{}-{nanos}-{seq}",
                    target.as_str(),
                    std::process::id()
                ));
                owned_temp
            }
        };
        let build_opts = BuildOptions {
            target: *target,
            repo: opts.repo.clone(),
            out: out_dir.clone(),
            origin: target.default_origin().to_owned(),
            base_path: target.default_base_path().to_owned(),
            mode: opts.mode,
            release_manifest: opts.release_manifest.clone(),
            bench_receipt: opts.bench_receipt.clone(),
            cagebench_receipt: opts.cagebench_receipt.clone(),
            attack_proof: opts.attack_proof.clone(),
            arcade_dir: opts.arcade_dir.clone(),
            island_dir: opts.island_dir.clone(),
            flagship_dir: opts.flagship_dir.clone(),
            pitch_media_dir: opts.pitch_media_dir.clone(),
            fonts_dir: opts.fonts_dir.clone(),
        };
        let manifest = build_site_with_replay(&build_opts, enable_replay)?;
        if opts.out.is_none() {
            let _ = fs::remove_dir_all(&out_dir);
        }
        manifests.push(manifest);
    }
    Ok(CheckReport { manifests })
}

pub fn deploy_site(
    opts: &crate::pages_deploy::DeployOptions,
) -> Result<crate::pages_deploy::DeployReport, SiteError> {
    crate::pages_deploy::deploy_pages(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_reader_caps_oversized_output() {
        let payload = vec![b'a'; 20_000];
        let kept = drain_bounded_reader(payload.as_slice(), 256)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(kept.len(), 256);
    }

    #[test]
    fn run_command_bounded_enforces_timeout_and_reaps_child() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let res = run_command_bounded(&mut cmd, None, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(
            matches!(res, Err(BoundedCommandError::TimedOut)),
            "hanging command must time out"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn collect_css_assets_hashes_and_sorts_and_non_css_uses_sha256() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-site-css-assets-{nanos}"));
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir failed: {e}"));

        let studio_bytes = b":root{color:#fff}\n";
        let site_bytes = b"body{margin:0}\n";
        let logo_bytes = b"<svg/>";
        let studio_name = crate::theme::write_hashed_css(&assets, "studio", studio_bytes)
            .unwrap_or_else(|e| panic!("write studio failed: {e}"));
        let site_name = crate::theme::write_hashed_css(&assets, "site", site_bytes)
            .unwrap_or_else(|e| panic!("write site failed: {e}"));
        fs::write(assets.join("logo.svg"), logo_bytes)
            .unwrap_or_else(|e| panic!("write logo failed: {e}"));

        let asset_versions = compute_asset_versions(&assets)
            .unwrap_or_else(|e| panic!("compute_asset_versions failed: {e}"));
        assert_eq!(
            asset_versions.get("logo.svg").map(String::as_str),
            Some(sha256_hex12(logo_bytes).as_str())
        );

        let (css_files, css_assets) = collect_css_assets(&assets)
            .unwrap_or_else(|e| panic!("collect_css_assets failed: {e}"));
        assert_eq!(css_files.get("site.css"), Some(&site_name));
        assert_eq!(css_files.get("studio.css"), Some(&studio_name));
        assert_eq!(css_assets.len(), 2);
        assert!(css_assets[0].path < css_assets[1].path);
        assert_eq!(css_assets[0].path, format!("assets/{site_name}"));
        assert_eq!(css_assets[0].raw_bytes, site_bytes.len() as u64);
        assert_eq!(css_assets[0].sha256, sha256_hex(site_bytes));
        assert_eq!(
            css_assets[0].gzip_bytes,
            crate::verify::deterministic_gzip_len(site_bytes)
                .unwrap_or_else(|e| panic!("gzip failed: {e}")) as u64
        );
        assert_eq!(css_assets[1].path, format!("assets/{studio_name}"));
        assert_eq!(css_assets[1].sha256, sha256_hex(studio_bytes));

        let resolver = UrlResolver::new("https://sharbh.dev", "/")
            .with_asset_versions(asset_versions)
            .with_css_files(css_files);
        assert_eq!(resolver.asset("site.css"), format!("/assets/{site_name}"));
        assert_eq!(
            resolver.asset("logo.svg"),
            format!("/assets/logo.svg?v={}", sha256_hex12(logo_bytes))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_asset_hashes_enforces_depth_entry_caps_and_rejects_symlinks() {
        let base =
            std::env::temp_dir().join(format!("srx-asset-hash-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let assets = base.join("assets");
        fs::create_dir_all(&assets).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
        fs::write(assets.join("a.txt"), b"a").unwrap_or_else(|e| panic!("write a: {e}"));
        fs::write(assets.join("b.txt"), b"b").unwrap_or_else(|e| panic!("write b: {e}"));
        fs::write(assets.join("c.txt"), b"c").unwrap_or_else(|e| panic!("write c: {e}"));

        let mut out = BTreeMap::new();
        let mut visited = 0usize;
        assert!(matches!(
            collect_asset_hashes(&assets, &assets, 0, &mut visited, 2, &mut out),
            Err(SiteError::BudgetExceeded(_))
        ));
        assert!(matches!(
            collect_asset_hashes(
                &assets,
                &assets,
                MAX_ASSET_HASH_DEPTH + 1,
                &mut visited,
                16,
                &mut out
            ),
            Err(SiteError::BudgetExceeded(_))
        ));

        #[cfg(unix)]
        {
            let link = base.join("assets-link");
            std::os::unix::fs::symlink(&assets, &link)
                .unwrap_or_else(|e| panic!("symlink failed: {e}"));
            assert!(matches!(
                compute_asset_versions(&link),
                Err(SiteError::SecurityViolation(_))
            ));
        }
        let _ = fs::remove_dir_all(&base);
    }
}
