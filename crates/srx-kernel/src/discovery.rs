//! Zero-config offline host discovery core (`#![forbid(unsafe_code)]`, `design/autodetect.md`).
//!
//! Performs symlink-safe metadata checks, bounded Git/SSH INI parsing, RFC 3986 proxy authority
//! redaction, Tier 0/0.5/1 `PATH` hydration validation, and policy-separated account discovery.

use crate::{EgressTier, HostDiscoveryConfig};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    HostDetectedDefaultsDto, HostDiscoveryDiagnostics, MAX_DISCOVERY_ACCOUNTS,
    MAX_DISCOVERY_PATH_ENTRIES, MAX_DISCOVERY_PROXY_HINTS, MAX_DISCOVERY_TEXT_BYTES, ObservedState,
    PathHydrationMode, PolicyVerdict as DiscoveryPolicyVerdict, ProbeStage, ProxyHintDto,
    ShadowAccountDto, account_fingerprint, canonical_account_id, sanitize_discovery_text,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Maximum bytes read from any single probe file (`64 KiB`).
pub const MAX_PROBE_FILE_BYTES: usize = 64 * 1024;
/// Maximum `[include]` recursion depth for Git INI parsing.
pub const MAX_INCLUDE_DEPTH: usize = 2;
/// Maximum directory entries inspected during a single directory scan.
pub const MAX_DIR_ENTRIES: usize = 128;
/// Maximum bytes accepted from a Tier 1 POSIX login shell stdout (`64 KiB`).
pub const MAX_SHELL_STDOUT_BYTES: usize = 64 * 1024;

/// Canonical metadata mapping one ambient provider environment variable to Sharbh IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderEnvSpec {
    pub env_key: &'static str,
    pub provider: &'static str,
    pub default_billing_class: &'static str,
    pub trust_ring_hint: &'static str,
}

/// Single source of truth for provider API env var names (never read secret values in discovery).
pub const CANONICAL_PROVIDER_ENV_KEYS: &[ProviderEnvSpec] = &[
    ProviderEnvSpec {
        env_key: "ANTHROPIC_API_KEY",
        provider: "anthropic",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "OPENAI_API_KEY",
        provider: "openai",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "GEMINI_API_KEY",
        provider: "google",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "GOOGLE_API_KEY",
        provider: "google",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "DEEPSEEK_API_KEY",
        provider: "deepseek",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "OPENROUTER_API_KEY",
        provider: "openrouter",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "MISTRAL_API_KEY",
        provider: "mistral",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "GROQ_API_KEY",
        provider: "groq",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "XAI_API_KEY",
        provider: "xai",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "COHERE_API_KEY",
        provider: "cohere",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "MINIMAX_API_KEY",
        provider: "minimax",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "KIMI_API_KEY",
        provider: "moonshot",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "MOONSHOT_API_KEY",
        provider: "moonshot",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "PERPLEXITY_API_KEY",
        provider: "perplexity",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "TOGETHER_API_KEY",
        provider: "together",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "FIREWORKS_API_KEY",
        provider: "fireworks",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "CEREBRAS_API_KEY",
        provider: "cerebras",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "ZHIPU_API_KEY",
        provider: "zhipu",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "AZURE_OPENAI_API_KEY",
        provider: "azure-openai",
        default_billing_class: "byok_direct",
        trust_ring_hint: "org_zdr",
    },
    ProviderEnvSpec {
        env_key: "AWS_SECRET_ACCESS_KEY",
        provider: "amazon-bedrock",
        default_billing_class: "metered_payg",
        trust_ring_hint: "org_zdr",
    },
    ProviderEnvSpec {
        env_key: "AWS_SESSION_TOKEN",
        provider: "amazon-bedrock",
        default_billing_class: "metered_payg",
        trust_ring_hint: "org_zdr",
    },
    ProviderEnvSpec {
        env_key: "GITHUB_TOKEN",
        provider: "github",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "GH_TOKEN",
        provider: "github",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "HF_TOKEN",
        provider: "huggingface",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "HUGGINGFACE_HUB_TOKEN",
        provider: "huggingface",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
    ProviderEnvSpec {
        env_key: "HUGGING_FACE_HUB_TOKEN",
        provider: "huggingface",
        default_billing_class: "byok_direct",
        trust_ring_hint: "personal",
    },
];

/// Ambient HTTP/SOCKS proxy variable names inspected as read-only hints.
pub const AMBIENT_PROXY_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Strict POSIX login shell basenames permitted for Tier 1 `PATH` hydration.
pub const POSIX_LOGIN_SHELL_ALLOWLIST: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// Metadata footprint descriptor for one external CLI or IDE tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalCliSpec {
    pub binary: &'static str,
    pub provider: &'static str,
    pub metadata_rel_paths: &'static [&'static str],
    pub xdg_data_rel_paths: &'static [&'static str],
    pub xdg_config_rel_paths: &'static [&'static str],
    pub dir_markers: &'static [&'static str],
}

/// All 13 Orca-audited external CLI/IDE footprints checked strictly offline (`stat`-only).
pub const EXTERNAL_CLI_SPECS: &[ExternalCliSpec] = &[
    ExternalCliSpec {
        binary: "claude",
        provider: "anthropic",
        metadata_rel_paths: &[".claude.json"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[".claude"],
    },
    ExternalCliSpec {
        binary: "codex",
        provider: "openai",
        metadata_rel_paths: &[".codex/auth.json", ".codex/config.toml"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "gemini",
        provider: "google",
        metadata_rel_paths: &[".gemini/oauth_creds.json", ".gemini/settings.json"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "copilot",
        provider: "github",
        metadata_rel_paths: &[
            ".copilot/config.json",
            "Library/Caches/copilot/copilot-user-cache.json",
        ],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &["copilot/config.json"],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "cursor",
        provider: "cursor",
        metadata_rel_paths: &[
            ".cursor/auth.json",
            ".cursor/cli-config.json",
            "Library/Application Support/Cursor/User/globalStorage/state.vscdb",
        ],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "agy",
        provider: "antigravity",
        metadata_rel_paths: &[],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[".gemini"],
    },
    ExternalCliSpec {
        binary: "opencode",
        provider: "opencode-go",
        metadata_rel_paths: &[
            ".local/share/opencode/auth.json",
            ".local/share/opencode/opencode.db",
            "Library/Application Support/opencode/auth.json",
            "Library/Application Support/opencode/opencode.db",
        ],
        xdg_data_rel_paths: &["opencode/auth.json", "opencode/opencode.db"],
        xdg_config_rel_paths: &[],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "grok",
        provider: "xai",
        metadata_rel_paths: &[".grok/auth.json"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "kimi",
        provider: "moonshot",
        metadata_rel_paths: &[".kimi/config.toml"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[".kimi/credentials"],
    },
    ExternalCliSpec {
        binary: "zcode",
        provider: "zhipu",
        metadata_rel_paths: &[".zcode/cli/config.json"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "muse",
        provider: "muse",
        metadata_rel_paths: &[".muse-version"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &[],
        dir_markers: &[".muse"],
    },
    ExternalCliSpec {
        binary: "gh",
        provider: "github",
        metadata_rel_paths: &[".config/gh/hosts.yml"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &["gh/hosts.yml"],
        dir_markers: &[],
    },
    ExternalCliSpec {
        binary: "glab",
        provider: "gitlab",
        metadata_rel_paths: &[".config/glab-cli/config.yml"],
        xdg_data_rel_paths: &[],
        xdg_config_rel_paths: &["glab-cli/config.yml"],
        dir_markers: &[],
    },
];

/// Abstract loopback listener ownership verdict mirrored without pulling `srx-sandbox-sys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackOwnerVerdict {
    SameUid { pid: u32, uid: u32 },
    OtherUid { uid: u32 },
    Unknown,
}

/// Non-following metadata classification for one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataStat {
    RegularFile,
    Directory,
    Symlink,
    Other,
    Missing,
}

/// Reason a bounded probe file read was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFileSkip {
    SymlinkOrSpecial,
    TooLarge,
    NotFound,
    IoError,
}

/// Injectable environment interface for hermetic empty-`HOME` discovery tests.
pub trait HostProbeEnv: Send + Sync {
    fn home_dir(&self) -> Option<PathBuf>;
    fn env_var_present(&self, key: &str) -> bool;
    /// Reads non-secret configuration variables (`PATH`, `SHELL`, `XDG_*`, proxy hints, `AWS_PROFILE`).
    /// Never call this for keys in [`CANONICAL_PROVIDER_ENV_KEYS`].
    fn env_var_value(&self, key: &str) -> Option<String>;
    fn stat_metadata(&self, path: &Path) -> MetadataStat;
    fn read_bounded_file(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<Option<String>, ProbeFileSkip>;
    fn list_dir_entries(&self, path: &Path, max_entries: usize) -> Vec<PathBuf>;
    fn is_executable_file(&self, path: &Path) -> bool;
    fn current_euid(&self) -> Option<u32>;
}

/// Native OS implementation backed by `std::fs::symlink_metadata` and `srx_sys`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeHostProbeEnv;

impl HostProbeEnv for NativeHostProbeEnv {
    fn home_dir(&self) -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("HOME").map(PathBuf::from)
        }
    }

    fn env_var_present(&self, key: &str) -> bool {
        let Some(val) = std::env::var_os(key) else {
            return false;
        };
        match val.to_str() {
            Some(s) => !s.trim().is_empty(),
            None => !val.is_empty(),
        }
    }

    fn env_var_value(&self, key: &str) -> Option<String> {
        let val = std::env::var(key).ok()?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    fn stat_metadata(&self, path: &Path) -> MetadataStat {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return MetadataStat::Missing;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            MetadataStat::Symlink
        } else if ft.is_file() {
            MetadataStat::RegularFile
        } else if ft.is_dir() {
            MetadataStat::Directory
        } else {
            MetadataStat::Other
        }
    }

    fn read_bounded_file(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<Option<String>, ProbeFileSkip> {
        match self.stat_metadata(path) {
            MetadataStat::Missing => return Ok(None),
            MetadataStat::Symlink | MetadataStat::Other | MetadataStat::Directory => {
                return Err(ProbeFileSkip::SymlinkOrSpecial);
            }
            MetadataStat::RegularFile => {}
        }
        let cap = u64::try_from(max_bytes).unwrap_or(MAX_PROBE_FILE_BYTES as u64);
        match srx_sys::read_regular_file_capped(path, cap, "host-discovery") {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| ProbeFileSkip::IoError),
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("symlink") || msg.contains("not a regular file") {
                    Err(ProbeFileSkip::SymlinkOrSpecial)
                } else if msg.contains("exceeds") {
                    Err(ProbeFileSkip::TooLarge)
                } else if msg.contains("No such file") {
                    Err(ProbeFileSkip::NotFound)
                } else {
                    Err(ProbeFileSkip::IoError)
                }
            }
        }
    }

    fn list_dir_entries(&self, path: &Path, max_entries: usize) -> Vec<PathBuf> {
        let Ok(iter) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in iter.take(max_entries.min(MAX_DIR_ENTRIES)).flatten() {
            out.push(entry.path());
        }
        out.sort();
        out
    }

    fn is_executable_file(&self, path: &Path) -> bool {
        srx_sys::is_safe_path_executable(path)
    }

    fn current_euid(&self) -> Option<u32> {
        None
    }
}

/// Returns the canonical `host-env:<VAR>` handle label.
#[must_use]
pub fn handle_label_env(var: &str) -> String {
    format!("host-env:{var}")
}

/// Returns the canonical `host-local:<engine>:<port>` handle label.
#[must_use]
pub fn handle_label_local(engine: &str, port: u16) -> String {
    format!("host-local:{engine}:{port}")
}

/// Returns the canonical `host-adc:<profile>` handle label.
#[must_use]
pub fn handle_label_adc(profile: &str) -> String {
    format!("host-adc:{profile}")
}

/// Returns the canonical `host-cli:<bin>` handle label.
#[must_use]
pub fn handle_label_cli(bin: &str) -> String {
    format!("host-cli:{bin}")
}

/// Derives the non-PII 12-hex-char fingerprint for `(provider, handle_label)`.
#[must_use]
pub fn derive_account_fp(provider: &str, handle_label: &str) -> String {
    account_fingerprint(canonical_account_id(provider, handle_label))
}

/// Parsed non-secret Git identity fields read offline without spawning `git`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GitIdentityDefaults {
    pub user_name: Option<String>,
    pub user_email: Option<String>,
    pub signing_key: Option<String>,
    pub gpg_format: Option<String>,
}

/// Ephemeral in-memory shadow defaults (`HostDetected`) strictly below `UserGlobal`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostDetectedDefaults {
    pub path_entries: Vec<String>,
    pub git_user_name: Option<String>,
    pub git_user_email: Option<String>,
    pub git_signing_key: Option<String>,
    pub gpg_format: Option<String>,
    pub ssh_pub_keys: Vec<String>,
    pub proxy_hints: Vec<ProxyHintDto>,
}

impl HostDetectedDefaults {
    /// Converts internal shadow defaults into the wire DTO.
    #[must_use]
    pub fn to_dto(&self) -> HostDetectedDefaultsDto {
        HostDetectedDefaultsDto {
            path_entries: self.path_entries.clone(),
            git_user_name: self.git_user_name.clone(),
            git_user_email: self.git_user_email.clone(),
            git_signing_key: self.git_signing_key.clone(),
            gpg_format: self.gpg_format.clone(),
            ssh_pub_keys: self.ssh_pub_keys.clone(),
            proxy_hints: self.proxy_hints.clone(),
        }
    }
}

/// One raw account observation separated from query-time policy verdicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowAccountRecord {
    pub account_fp: String,
    pub provider: String,
    pub handle_label: String,
    pub default_billing_class: String,
    pub trust_ring_hint: String,
    pub observed: ObservedState,
    pub source_kind: String,
    pub usage_source: String,
}

impl ShadowAccountRecord {
    /// Evaluates policy live against `egress` and `mdm` and returns the wire DTO.
    #[must_use]
    pub fn to_dto(&self, egress: EgressTier, mdm: &HostDiscoveryConfig) -> ShadowAccountDto {
        ShadowAccountDto {
            account_fp: self.account_fp.clone(),
            provider: self.provider.clone(),
            handle_label: self.handle_label.clone(),
            default_billing_class: self.default_billing_class.clone(),
            trust_ring_hint: self.trust_ring_hint.clone(),
            observed: self.observed,
            verdict: evaluate_discovery_policy_verdict(
                self.observed,
                &self.source_kind,
                egress,
                mdm,
            ),
            source_kind: self.source_kind.clone(),
            usage_source: self.usage_source.clone(),
        }
    }
}

/// Ephemeral in-memory inventory of shadow accounts discovered offline.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShadowAccountInventory {
    pub records: Vec<ShadowAccountRecord>,
}

impl ShadowAccountInventory {
    /// Inserts a record unless the account fingerprint already exists or the cap is reached.
    pub fn push_unique(&mut self, record: ShadowAccountRecord) {
        if self.records.len() >= MAX_DISCOVERY_ACCOUNTS {
            return;
        }
        if self
            .records
            .iter()
            .any(|existing| existing.account_fp == record.account_fp)
        {
            return;
        }
        self.records.push(record);
    }

    /// Materializes wire DTOs using live `egress` and `OrgMdm` clamps.
    #[must_use]
    pub fn to_dtos(&self, egress: EgressTier, mdm: &HostDiscoveryConfig) -> Vec<ShadowAccountDto> {
        self.records.iter().map(|r| r.to_dto(egress, mdm)).collect()
    }
}

/// Output produced by synchronous Phase 0 offline host discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phase0DiscoveryOutput {
    pub probe_stage: ProbeStage,
    pub defaults: HostDetectedDefaults,
    pub inventory: ShadowAccountInventory,
    pub diagnostics: HostDiscoveryDiagnostics,
    pub needs_phase1b_shell_path: bool,
}

fn push_unique_path(out: &mut Vec<String>, seen: &mut BTreeSet<String>, raw: &str) {
    if out.len() >= MAX_DISCOVERY_PATH_ENTRIES {
        return;
    }
    let clean = sanitize_discovery_text(raw.trim(), MAX_DISCOVERY_TEXT_BYTES);
    if clean.is_empty() {
        return;
    }
    if seen.insert(clean.clone()) {
        out.push(clean);
    }
}

/// Splits a raw `PATH` value by platform separator (`:` on Unix, `;` on Windows).
#[must_use]
pub fn split_path_entries(raw: &str) -> Vec<String> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for part in raw.split(sep) {
        push_unique_path(&mut out, &mut seen, part);
    }
    out
}

/// Parses bounded stdout from Tier 1 `$SHELL -l -c 'printenv PATH'`.
#[must_use]
pub fn parse_shell_path_output(raw_stdout: &[u8]) -> Vec<String> {
    let capped = &raw_stdout[..raw_stdout.len().min(MAX_SHELL_STDOUT_BYTES)];
    let Ok(text) = core::str::from_utf8(capped) else {
        return Vec::new();
    };
    let last_line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    split_path_entries(last_line)
}

/// Merges current `PATH` with Tier 0 static directories and Tier 0.5 shim directories.
#[must_use]
pub fn build_static_and_shim_path(env: &dyn HostProbeEnv) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    if let Some(cur) = env.env_var_value("PATH") {
        for entry in split_path_entries(&cur) {
            push_unique_path(&mut out, &mut seen, &entry);
        }
    }

    if let Ok(Some(etc_paths)) =
        env.read_bounded_file(Path::new("/etc/paths"), MAX_PROBE_FILE_BYTES)
    {
        for line in etc_paths.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                push_unique_path(&mut out, &mut seen, trimmed);
            }
        }
    }

    for file in env.list_dir_entries(Path::new("/etc/paths.d"), MAX_DIR_ENTRIES) {
        if let Ok(Some(content)) = env.read_bounded_file(&file, MAX_PROBE_FILE_BYTES) {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    push_unique_path(&mut out, &mut seen, trimmed);
                }
            }
        }
    }

    for fixed in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/nix/var/nix/profiles/default/bin",
    ] {
        push_unique_path(&mut out, &mut seen, fixed);
    }

    if let Some(home) = env.home_dir() {
        for rel in [
            ".cargo/bin",
            ".local/bin",
            ".local/share/mise/shims",
            ".asdf/shims",
            ".nix-profile/bin",
            ".volta/bin",
            ".pyenv/shims",
            ".rbenv/shims",
            "go/bin",
        ] {
            let joined = home.join(rel);
            push_unique_path(&mut out, &mut seen, &joined.to_string_lossy());
        }
    }

    out
}

/// Returns `true` when the inherited process `PATH` looks like a stripped GUI launch.
#[must_use]
pub fn is_stripped_gui_path(current_path_entries: &[String]) -> bool {
    if current_path_entries.len() <= 3 {
        return true;
    }
    let has_brew = current_path_entries
        .iter()
        .any(|p| p == "/opt/homebrew/bin");
    let has_local = current_path_entries.iter().any(|p| p == "/usr/local/bin");
    !has_brew && !has_local
}

/// Validates that `shell_path` is listed verbatim in `/etc/shells` and uses a POSIX basename.
pub fn validate_posix_login_shell(
    shell_path: &str,
    etc_shells_contents: &str,
) -> Result<PathBuf, PathHydrationMode> {
    let trimmed = shell_path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.chars().any(char::is_control) {
        return Err(PathHydrationMode::SkippedNonPosix);
    }
    let in_etc_shells = etc_shells_contents.lines().any(|line| {
        let candidate = line.trim();
        !candidate.is_empty() && !candidate.starts_with('#') && candidate == trimmed
    });
    if !in_etc_shells {
        return Err(PathHydrationMode::SkippedNonPosix);
    }
    let path = PathBuf::from(trimmed);
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return Err(PathHydrationMode::SkippedNonPosix);
    };
    if !POSIX_LOGIN_SHELL_ALLOWLIST.contains(&base) {
        return Err(PathHydrationMode::SkippedNonPosix);
    }
    Ok(path)
}

fn expand_tilde_path(raw: &str, base_dir: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.map(|h| h.join(rest));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        Some(base_dir.join(p))
    }
}

fn parse_git_ini_file(
    env: &dyn HostProbeEnv,
    path: &Path,
    depth: usize,
    home: Option<&Path>,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut GitIdentityDefaults,
    symlink_skips: &mut u16,
) {
    if depth > MAX_INCLUDE_DEPTH || !visited.insert(path.to_path_buf()) {
        return;
    }
    let content = match env.read_bounded_file(path, MAX_PROBE_FILE_BYTES) {
        Ok(Some(text)) => text,
        Ok(None) => return,
        Err(ProbeFileSkip::SymlinkOrSpecial) => {
            *symlink_skips = symlink_skips.saturating_add(1);
            return;
        }
        Err(_) => return,
    };

    let base_dir = path.parent().unwrap_or_else(|| Path::new("/"));
    let mut section = String::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let sec_head = inner.split_whitespace().next().unwrap_or("");
            section = sec_head.to_ascii_lowercase();
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        let clean = sanitize_discovery_text(val, MAX_DISCOVERY_TEXT_BYTES);
        if clean.is_empty() {
            continue;
        }
        match (section.as_str(), key.as_str()) {
            ("user", "name") => out.user_name = Some(clean),
            ("user", "email") => out.user_email = Some(clean),
            ("user", "signingkey") => out.signing_key = Some(clean),
            ("gpg", "format") => out.gpg_format = Some(clean),
            ("include", "path") => {
                if depth < MAX_INCLUDE_DEPTH
                    && let Some(inc) = expand_tilde_path(val, base_dir, home)
                {
                    parse_git_ini_file(env, &inc, depth + 1, home, visited, out, symlink_skips);
                }
            }
            // Deliberately ignore `[core]` (`fsmonitor`, etc.) and `[credential]` (`helper`, etc.).
            _ => {}
        }
    }
}

/// Parses Git and SSH identity metadata using a bounded pure-Rust INI reader (zero `git` spawn).
pub fn parse_git_identity(env: &dyn HostProbeEnv, symlink_skips: &mut u16) -> GitIdentityDefaults {
    let mut out = GitIdentityDefaults::default();
    let mut visited = BTreeSet::new();
    let home = env.home_dir();

    if let Some(ref h) = home {
        let global_cfg = h.join(".gitconfig");
        parse_git_ini_file(
            env,
            &global_cfg,
            0,
            Some(h.as_path()),
            &mut visited,
            &mut out,
            symlink_skips,
        );
    }

    let xdg_cfg = env
        .env_var_value("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".config")));
    if let Some(xdg) = xdg_cfg {
        let git_cfg = xdg.join("git/config");
        parse_git_ini_file(
            env,
            &git_cfg,
            0,
            home.as_deref(),
            &mut visited,
            &mut out,
            symlink_skips,
        );
    }

    out
}

/// Lists regular non-symlink `~/.ssh/*.pub` public key paths without reading private keys.
pub fn scan_ssh_pub_keys(env: &dyn HostProbeEnv, symlink_skips: &mut u16) -> Vec<String> {
    let Some(home) = env.home_dir() else {
        return Vec::new();
    };
    let ssh_dir = home.join(".ssh");
    if env.stat_metadata(&ssh_dir) != MetadataStat::Directory {
        if env.stat_metadata(&ssh_dir) == MetadataStat::Symlink {
            *symlink_skips = symlink_skips.saturating_add(1);
        }
        return Vec::new();
    }
    let mut keys = Vec::new();
    for entry in env.list_dir_entries(&ssh_dir, MAX_DIR_ENTRIES) {
        let is_pub = entry
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pub"));
        if !is_pub {
            continue;
        }
        match env.stat_metadata(&entry) {
            MetadataStat::RegularFile => {
                keys.push(sanitize_discovery_text(
                    &entry.to_string_lossy(),
                    MAX_DISCOVERY_TEXT_BYTES,
                ));
            }
            MetadataStat::Symlink | MetadataStat::Other => {
                *symlink_skips = symlink_skips.saturating_add(1);
            }
            MetadataStat::Directory | MetadataStat::Missing => {}
        }
    }
    keys
}

/// Strips RFC 3986 `userinfo@` from a proxy URL and runs `LinearSecretMatcher` as defense-in-depth.
#[must_use]
pub fn redact_proxy_url(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    let (prefix, rest) = match trimmed.split_once("://") {
        Some((scheme, after)) => (format!("{scheme}://"), after),
        None => (String::new(), trimmed),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];

    let (clean_authority, mut stripped) = match authority.rsplit_once('@') {
        Some((_userinfo, hostport)) => (hostport, true),
        None => (authority, false),
    };

    let rebuilt = format!("{prefix}{clean_authority}{tail}");
    let (scrubbed, hits) = LinearSecretMatcher::new().redact(&rebuilt);
    if hits > 0 {
        stripped = true;
    }
    (
        sanitize_discovery_text(&scrubbed, MAX_DISCOVERY_TEXT_BYTES),
        stripped,
    )
}

fn append_loopback_no_proxy(raw: &str) -> String {
    let mut parts = Vec::new();
    let mut seen = BTreeSet::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower) {
            parts.push(trimmed.to_owned());
        }
    }
    for host in ["localhost", "127.0.0.1", "::1"] {
        if seen.insert(host.to_owned()) {
            parts.push(host.to_owned());
        }
    }
    sanitize_discovery_text(&parts.join(","), MAX_DISCOVERY_TEXT_BYTES)
}

/// Collects read-only redacted proxy hints from ambient environment variables.
#[must_use]
pub fn collect_proxy_hints(
    env: &dyn HostProbeEnv,
    egress: EgressTier,
    mdm: &HostDiscoveryConfig,
) -> Vec<ProxyHintDto> {
    let verdict = if !mdm.enabled {
        DiscoveryPolicyVerdict::BlockedByMdm
    } else if egress == EgressTier::AirgapLocal {
        DiscoveryPolicyVerdict::BlockedByAirgap
    } else {
        DiscoveryPolicyVerdict::NeedsConfirmation
    };

    let mut out = Vec::new();
    for &key in AMBIENT_PROXY_ENV_KEYS {
        if out.len() >= MAX_DISCOVERY_PROXY_HINTS {
            break;
        }
        let Some(raw) = env.env_var_value(key) else {
            continue;
        };
        let is_no_proxy = key.eq_ignore_ascii_case("NO_PROXY");
        let (redacted_url, credentials_stripped) = if is_no_proxy {
            (append_loopback_no_proxy(&raw), false)
        } else {
            redact_proxy_url(&raw)
        };
        out.push(ProxyHintDto {
            env_key: key.to_owned(),
            redacted_url,
            credentials_stripped,
            verdict,
        });
    }
    out
}

/// Evaluates live policy verdict separately from raw [`ObservedState`].
#[must_use]
pub fn evaluate_discovery_policy_verdict(
    observed: ObservedState,
    source_kind: &str,
    egress: EgressTier,
    mdm: &HostDiscoveryConfig,
) -> DiscoveryPolicyVerdict {
    if !mdm.enabled {
        return DiscoveryPolicyVerdict::BlockedByMdm;
    }
    if source_kind == "local" && !mdm.allow_local_llm_probe {
        return DiscoveryPolicyVerdict::BlockedByMdm;
    }
    if source_kind != "local" && !mdm.allow_account_probes {
        return DiscoveryPolicyVerdict::BlockedByMdm;
    }
    match observed {
        ObservedState::ActiveLocal => DiscoveryPolicyVerdict::Allowed,
        ObservedState::RejectedUnowned => DiscoveryPolicyVerdict::NeedsConfirmation,
        ObservedState::DetectedUnconfirmed
        | ObservedState::Promoted
        | ObservedState::BinaryOnly
        | ObservedState::SessionMetadataPresent => {
            if egress == EgressTier::AirgapLocal {
                DiscoveryPolicyVerdict::BlockedByAirgap
            } else {
                DiscoveryPolicyVerdict::NeedsConfirmation
            }
        }
    }
}

fn find_binary_in_path(env: &dyn HostProbeEnv, path_entries: &[String], binary: &str) -> bool {
    let bin_name = if cfg!(windows) {
        format!("{binary}.exe")
    } else {
        binary.to_owned()
    };
    path_entries
        .iter()
        .any(|dir| env.is_executable_file(&Path::new(dir).join(&bin_name)))
}

fn check_cli_metadata(
    env: &dyn HostProbeEnv,
    spec: &ExternalCliSpec,
    home: Option<&Path>,
    xdg_data: Option<&Path>,
    xdg_config: Option<&Path>,
    symlink_skips: &mut u16,
) -> bool {
    let mut found = false;
    let mut check_stat = |p: PathBuf, want_dir: bool| match env.stat_metadata(&p) {
        MetadataStat::RegularFile if !want_dir => found = true,
        MetadataStat::Directory if want_dir => found = true,
        MetadataStat::Symlink | MetadataStat::Other => {
            *symlink_skips = symlink_skips.saturating_add(1);
        }
        _ => {}
    };

    if let Some(h) = home {
        for rel in spec.metadata_rel_paths {
            check_stat(h.join(rel), false);
        }
        for rel in spec.dir_markers {
            check_stat(h.join(rel), true);
        }
    }
    if let Some(xd) = xdg_data {
        for rel in spec.xdg_data_rel_paths {
            check_stat(xd.join(rel), false);
        }
    }
    if let Some(xc) = xdg_config {
        for rel in spec.xdg_config_rel_paths {
            check_stat(xc.join(rel), false);
        }
    }
    found
}

/// Runs synchronous Phase 0 offline host discovery (`< 1 ms` target, zero subprocesses).
#[must_use]
pub fn run_phase0_discovery(
    env: &dyn HostProbeEnv,
    mdm: &HostDiscoveryConfig,
    egress: EgressTier,
) -> Phase0DiscoveryOutput {
    let start = Instant::now();
    let mut symlink_skips = 0u16;
    let mut mdm_suppressed_probes = 0u16;
    let mut inventory = ShadowAccountInventory::default();

    let raw_path_entries = env
        .env_var_value("PATH")
        .map(|p| split_path_entries(&p))
        .unwrap_or_default();
    let path_entries = if mdm.enabled {
        build_static_and_shim_path(env)
    } else {
        raw_path_entries.clone()
    };

    let (git, ssh_pub_keys, proxy_hints) = if mdm.enabled {
        (
            parse_git_identity(env, &mut symlink_skips),
            scan_ssh_pub_keys(env, &mut symlink_skips),
            collect_proxy_hints(env, egress, mdm),
        )
    } else {
        mdm_suppressed_probes = mdm_suppressed_probes.saturating_add(1);
        (GitIdentityDefaults::default(), Vec::new(), Vec::new())
    };

    if mdm.enabled && mdm.allow_account_probes {
        for spec in CANONICAL_PROVIDER_ENV_KEYS {
            if env.env_var_present(spec.env_key) {
                let handle = handle_label_env(spec.env_key);
                inventory.push_unique(ShadowAccountRecord {
                    account_fp: derive_account_fp(spec.provider, &handle),
                    provider: spec.provider.to_owned(),
                    handle_label: handle,
                    default_billing_class: spec.default_billing_class.to_owned(),
                    trust_ring_hint: spec.trust_ring_hint.to_owned(),
                    observed: ObservedState::DetectedUnconfirmed,
                    source_kind: "env".to_owned(),
                    usage_source: "none".to_owned(),
                });
            }
        }

        let home = env.home_dir();
        if let Some(ref h) = home {
            for rel in [".aws/config", ".aws/credentials"] {
                match env.stat_metadata(&h.join(rel)) {
                    MetadataStat::RegularFile => {
                        let profile = env
                            .env_var_value("AWS_PROFILE")
                            .map(|p| sanitize_discovery_text(&p, 64))
                            .filter(|p| !p.is_empty())
                            .unwrap_or_else(|| "default".to_owned());
                        let handle = handle_label_adc(&format!("aws-{profile}"));
                        inventory.push_unique(ShadowAccountRecord {
                            account_fp: derive_account_fp("amazon-bedrock", &handle),
                            provider: "amazon-bedrock".to_owned(),
                            handle_label: handle,
                            default_billing_class: "metered_payg".to_owned(),
                            trust_ring_hint: "org_zdr".to_owned(),
                            observed: ObservedState::DetectedUnconfirmed,
                            source_kind: "adc".to_owned(),
                            usage_source: "none".to_owned(),
                        });
                        break;
                    }
                    MetadataStat::Symlink | MetadataStat::Other => {
                        symlink_skips = symlink_skips.saturating_add(1);
                    }
                    _ => {}
                }
            }

            let gcp_adc = h.join(".config/gcloud/application_default_credentials.json");
            match env.stat_metadata(&gcp_adc) {
                MetadataStat::RegularFile => {
                    let handle = handle_label_adc("gcp-default");
                    inventory.push_unique(ShadowAccountRecord {
                        account_fp: derive_account_fp("google-vertex", &handle),
                        provider: "google-vertex".to_owned(),
                        handle_label: handle,
                        default_billing_class: "metered_payg".to_owned(),
                        trust_ring_hint: "org_zdr".to_owned(),
                        observed: ObservedState::DetectedUnconfirmed,
                        source_kind: "adc".to_owned(),
                        usage_source: "none".to_owned(),
                    });
                }
                MetadataStat::Symlink | MetadataStat::Other => {
                    symlink_skips = symlink_skips.saturating_add(1);
                }
                _ => {}
            }
        }

        let xdg_data = env
            .env_var_value("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
        let xdg_config = env
            .env_var_value("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")));

        for spec in EXTERNAL_CLI_SPECS {
            let has_bin = find_binary_in_path(env, &path_entries, spec.binary);
            let has_meta = check_cli_metadata(
                env,
                spec,
                home.as_deref(),
                xdg_data.as_deref(),
                xdg_config.as_deref(),
                &mut symlink_skips,
            );
            if !has_bin && !has_meta {
                continue;
            }
            let observed = if has_meta {
                ObservedState::SessionMetadataPresent
            } else {
                ObservedState::BinaryOnly
            };
            let handle = handle_label_cli(spec.binary);
            inventory.push_unique(ShadowAccountRecord {
                account_fp: derive_account_fp(spec.provider, &handle),
                provider: spec.provider.to_owned(),
                handle_label: handle,
                default_billing_class: "byok_direct".to_owned(),
                trust_ring_hint: "personal".to_owned(),
                observed,
                source_kind: "cli".to_owned(),
                usage_source: "none".to_owned(),
            });
        }
    } else if mdm.enabled {
        mdm_suppressed_probes = mdm_suppressed_probes.saturating_add(1);
    }

    let mut counts_by_state = BTreeMap::new();
    for rec in &inventory.records {
        let key = format!("{:?}", rec.observed);
        let entry = counts_by_state.entry(key).or_insert(0u16);
        *entry = entry.saturating_add(1);
    }

    let path_hydration_mode = if !mdm.enabled {
        PathHydrationMode::DisabledByMdm
    } else {
        PathHydrationMode::StaticOnly
    };
    let phase0_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);

    Phase0DiscoveryOutput {
        probe_stage: ProbeStage::Pending,
        defaults: HostDetectedDefaults {
            path_entries,
            git_user_name: git.user_name,
            git_user_email: git.user_email,
            git_signing_key: git.signing_key,
            gpg_format: git.gpg_format,
            ssh_pub_keys,
            proxy_hints,
        },
        inventory,
        diagnostics: HostDiscoveryDiagnostics {
            discovery_epoch: 1,
            phase0_ms,
            phase1a_ms: 0,
            phase1b_ms: 0,
            path_hydration_mode,
            local_engines_accepted: 0,
            local_engines_rejected_unowned_uid: 0,
            symlink_skips,
            mdm_suppressed_probes,
            counts_by_state,
        },
        needs_phase1b_shell_path: mdm.enabled && is_stripped_gui_path(&raw_path_entries),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeHostProbeEnv {
        home: Option<PathBuf>,
        env_present: BTreeSet<String>,
        env_values: BTreeMap<String, String>,
        files: BTreeMap<PathBuf, String>,
        dirs: BTreeSet<PathBuf>,
        symlinks: BTreeSet<PathBuf>,
        execs: BTreeSet<PathBuf>,
        euid: Option<u32>,
        value_reads: Mutex<Vec<String>>,
    }

    impl HostProbeEnv for FakeHostProbeEnv {
        fn home_dir(&self) -> Option<PathBuf> {
            self.home.clone()
        }

        fn env_var_present(&self, key: &str) -> bool {
            self.env_present.contains(key) || self.env_values.contains_key(key)
        }

        fn env_var_value(&self, key: &str) -> Option<String> {
            if let Ok(mut guard) = self.value_reads.lock() {
                guard.push(key.to_owned());
            }
            self.env_values.get(key).cloned()
        }

        fn stat_metadata(&self, path: &Path) -> MetadataStat {
            if self.symlinks.contains(path) {
                MetadataStat::Symlink
            } else if self.files.contains_key(path) {
                MetadataStat::RegularFile
            } else if self.dirs.contains(path) {
                MetadataStat::Directory
            } else {
                MetadataStat::Missing
            }
        }

        fn read_bounded_file(
            &self,
            path: &Path,
            max_bytes: usize,
        ) -> Result<Option<String>, ProbeFileSkip> {
            if self.symlinks.contains(path) {
                return Err(ProbeFileSkip::SymlinkOrSpecial);
            }
            let Some(text) = self.files.get(path) else {
                return Ok(None);
            };
            if text.len() > max_bytes {
                return Err(ProbeFileSkip::TooLarge);
            }
            Ok(Some(text.clone()))
        }

        fn list_dir_entries(&self, path: &Path, max_entries: usize) -> Vec<PathBuf> {
            let mut entries = BTreeSet::new();
            for p in self
                .files
                .keys()
                .chain(self.symlinks.iter())
                .chain(self.dirs.iter())
            {
                if p.parent() == Some(path) {
                    entries.insert(p.clone());
                }
            }
            entries.into_iter().take(max_entries).collect()
        }

        fn is_executable_file(&self, path: &Path) -> bool {
            self.execs.contains(path)
        }

        fn current_euid(&self) -> Option<u32> {
            self.euid
        }
    }

    #[test]
    fn empty_home_cold_start_succeeds_without_accounts() {
        let env = FakeHostProbeEnv::default();
        let mdm = HostDiscoveryConfig::default();
        let out = run_phase0_discovery(&env, &mdm, EgressTier::AirgapLocal);
        assert_eq!(out.probe_stage, ProbeStage::Pending);
        assert!(out.inventory.records.is_empty());
        assert!(out.defaults.git_user_name.is_none());
        assert!(out.defaults.ssh_pub_keys.is_empty());
        assert!(out.defaults.proxy_hints.is_empty());
        assert_eq!(out.diagnostics.symlink_skips, 0);
        assert_eq!(out.diagnostics.mdm_suppressed_probes, 0);
        assert!(out.needs_phase1b_shell_path);
    }

    #[test]
    fn provider_env_keys_never_read_values_and_stay_collision_free() -> Result<(), String> {
        let mut env = FakeHostProbeEnv::default();
        for key in [
            "HF_TOKEN",
            "HUGGINGFACE_HUB_TOKEN",
            "HUGGING_FACE_HUB_TOKEN",
            "DEEPSEEK_API_KEY",
            "MINIMAX_API_KEY",
            "KIMI_API_KEY",
            "MOONSHOT_API_KEY",
        ] {
            env.env_present.insert(key.to_owned());
        }
        let out = run_phase0_discovery(
            &env,
            &HostDiscoveryConfig::default(),
            EgressTier::AirgapLocal,
        );
        assert_eq!(out.inventory.records.len(), 7);
        let fps: BTreeSet<&str> = out
            .inventory
            .records
            .iter()
            .map(|r| r.account_fp.as_str())
            .collect();
        assert_eq!(fps.len(), 7);

        let reads = env
            .value_reads
            .lock()
            .map_err(|_| String::from("value_reads lock poisoned"))?;
        for spec in CANONICAL_PROVIDER_ENV_KEYS {
            assert!(
                !reads.iter().any(|k| k == spec.env_key),
                "secret env var value must never be read: {}",
                spec.env_key
            );
        }
        Ok(())
    }

    #[test]
    fn bounded_git_ini_reader_handles_includes_cycles_and_skips_symlinks() {
        let home = PathBuf::from("/fake/home");
        let mut env = FakeHostProbeEnv {
            home: Some(home.clone()),
            ..Default::default()
        };
        env.files.insert(
            home.join(".gitconfig"),
            "\
[user]\n\
  name = Ada Lovelace\n\
  email = ada@example.org\n\
[core]\n\
  fsmonitor = /evil/hook\n\
[credential]\n\
  helper = !evil\n\
[include]\n\
  path = ~/.git-d1\n\
  path = ~/.git-sym\n"
                .to_owned(),
        );
        env.files.insert(
            home.join(".git-d1"),
            "[gpg]\nformat = ssh\n[include]\npath = ~/.git-d2\n".to_owned(),
        );
        env.files.insert(
            home.join(".git-d2"),
            "[user]\nsigningkey = ~/.ssh/id_ed25519.pub\n[include]\npath = ~/.git-d3\n".to_owned(),
        );
        // Depth 3 must be ignored (`MAX_INCLUDE_DEPTH = 2`).
        env.files.insert(
            home.join(".git-d3"),
            "[user]\nname = Depth3ShouldNotApply\n".to_owned(),
        );
        // Self-cycle safety.
        env.files.insert(
            home.join(".config/git/config"),
            "[include]\npath = ~/.config/git/config\n".to_owned(),
        );
        env.symlinks.insert(home.join(".git-sym"));
        env.dirs.insert(home.join(".ssh"));
        env.files.insert(
            home.join(".ssh/id_ed25519.pub"),
            "ssh-ed25519 AAA".to_owned(),
        );
        env.files
            .insert(home.join(".ssh/id_ed25519"), "PRIVATE".to_owned());
        env.symlinks.insert(home.join(".ssh/linked.pub"));

        let mut skips = 0u16;
        let git = parse_git_identity(&env, &mut skips);
        assert_eq!(git.user_name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(git.user_email.as_deref(), Some("ada@example.org"));
        assert_eq!(git.gpg_format.as_deref(), Some("ssh"));
        assert_eq!(git.signing_key.as_deref(), Some("~/.ssh/id_ed25519.pub"));
        assert_eq!(skips, 1);

        let ssh_keys = scan_ssh_pub_keys(&env, &mut skips);
        assert_eq!(ssh_keys, vec!["/fake/home/.ssh/id_ed25519.pub"]);
        assert_eq!(skips, 2);
    }

    #[test]
    fn rfc3986_proxy_redactor_strips_userinfo_and_appends_loopback_no_proxy() {
        let (url, stripped) = redact_proxy_url("http://alice:hunter2@proxy.corp:8080/path?x=1");
        assert_eq!(url, "http://proxy.corp:8080/path?x=1");
        assert!(stripped);

        let (v6, v6_stripped) = redact_proxy_url("http://[::1]:8080");
        assert_eq!(v6, "http://[::1]:8080");
        assert!(!v6_stripped);

        let mut env = FakeHostProbeEnv::default();
        env.env_values.insert(
            "HTTPS_PROXY".to_owned(),
            "http://bob:p%40ss@proxy.internal:3128".to_owned(),
        );
        env.env_values
            .insert("NO_PROXY".to_owned(), "corp.internal,localhost".to_owned());
        let hints = collect_proxy_hints(
            &env,
            EgressTier::AirgapLocal,
            &HostDiscoveryConfig::default(),
        );
        assert_eq!(hints.len(), 2);
        let https = hints.iter().find(|h| h.env_key == "HTTPS_PROXY");
        assert_eq!(
            https.map(|h| (h.redacted_url.as_str(), h.credentials_stripped, h.verdict)),
            Some((
                "http://proxy.internal:3128",
                true,
                DiscoveryPolicyVerdict::BlockedByAirgap
            ))
        );
        let no_proxy = hints.iter().find(|h| h.env_key == "NO_PROXY");
        assert_eq!(
            no_proxy.map(|h| h.redacted_url.as_str()),
            Some("corp.internal,localhost,127.0.0.1,::1")
        );
    }

    #[test]
    fn path_hydration_and_posix_shell_allowlist() -> Result<(), PathHydrationMode> {
        let etc_shells = "# comment\n/bin/sh\n/bin/bash\n/bin/zsh\n/opt/homebrew/bin/fish\n";
        assert_eq!(
            validate_posix_login_shell("/bin/zsh", etc_shells)?,
            PathBuf::from("/bin/zsh")
        );
        assert_eq!(
            validate_posix_login_shell("/bin/bash", etc_shells)?,
            PathBuf::from("/bin/bash")
        );
        assert_eq!(
            validate_posix_login_shell("/opt/homebrew/bin/fish", etc_shells),
            Err(PathHydrationMode::SkippedNonPosix)
        );
        assert_eq!(
            validate_posix_login_shell("/usr/local/bin/nu", etc_shells),
            Err(PathHydrationMode::SkippedNonPosix)
        );
        assert_eq!(
            validate_posix_login_shell("/tmp/zsh", etc_shells),
            Err(PathHydrationMode::SkippedNonPosix)
        );

        let parsed = parse_shell_path_output(b"banner\n/opt/homebrew/bin:/usr/bin:/bin:/usr/bin\n");
        assert_eq!(parsed, vec!["/opt/homebrew/bin", "/usr/bin", "/bin"]);
        assert!(is_stripped_gui_path(&parsed));
        assert!(!is_stripped_gui_path(&[
            "/opt/homebrew/bin".into(),
            "/usr/local/bin".into(),
            "/usr/bin".into(),
            "/bin".into(),
        ]));
        Ok(())
    }

    #[test]
    fn external_cli_specs_cover_13_tools_and_mdm_clamps_live_verdicts() {
        assert_eq!(EXTERNAL_CLI_SPECS.len(), 13);
        let home = PathBuf::from("/fake/home");
        let mut env = FakeHostProbeEnv {
            home: Some(home.clone()),
            ..Default::default()
        };
        env.env_values
            .insert("PATH".to_owned(), "/opt/homebrew/bin:/usr/bin".to_owned());
        env.execs.insert(PathBuf::from("/opt/homebrew/bin/claude"));
        env.execs.insert(PathBuf::from("/opt/homebrew/bin/codex"));
        env.files
            .insert(home.join(".codex/auth.json"), "SECRET_UNREAD".to_owned());
        env.symlinks.insert(home.join(".grok/auth.json"));
        env.files.insert(
            home.join(".aws/credentials"),
            "SECRET_AWS_UNREAD".to_owned(),
        );
        env.files.insert(
            home.join(".config/gcloud/application_default_credentials.json"),
            "SECRET_GCP_UNREAD".to_owned(),
        );

        let mdm_on = HostDiscoveryConfig::default();
        let out = run_phase0_discovery(&env, &mdm_on, EgressTier::AirgapLocal);
        assert!(out.diagnostics.symlink_skips >= 1);

        let claude = out
            .inventory
            .records
            .iter()
            .find(|r| r.handle_label == "host-cli:claude");
        assert_eq!(claude.map(|r| r.observed), Some(ObservedState::BinaryOnly));

        let codex = out
            .inventory
            .records
            .iter()
            .find(|r| r.handle_label == "host-cli:codex");
        assert_eq!(
            codex.map(|r| r.observed),
            Some(ObservedState::SessionMetadataPresent)
        );
        assert_eq!(
            codex.map(|r| r.to_dto(EgressTier::AirgapLocal, &mdm_on).verdict),
            Some(DiscoveryPolicyVerdict::BlockedByAirgap)
        );
        assert_eq!(
            codex.map(|r| r.to_dto(EgressTier::InternetRelay, &mdm_on).verdict),
            Some(DiscoveryPolicyVerdict::NeedsConfirmation)
        );

        let mdm_no_acct = HostDiscoveryConfig {
            allow_account_probes: false,
            ..mdm_on
        };
        let clamped = run_phase0_discovery(&env, &mdm_no_acct, EgressTier::InternetRelay);
        assert!(clamped.inventory.records.is_empty());
        assert_eq!(clamped.diagnostics.mdm_suppressed_probes, 1);

        assert_eq!(
            evaluate_discovery_policy_verdict(
                ObservedState::ActiveLocal,
                "local",
                EgressTier::AirgapLocal,
                &mdm_on
            ),
            DiscoveryPolicyVerdict::Allowed
        );
        assert_eq!(
            evaluate_discovery_policy_verdict(
                ObservedState::ActiveLocal,
                "local",
                EgressTier::AirgapLocal,
                &HostDiscoveryConfig {
                    allow_local_llm_probe: false,
                    ..mdm_on
                }
            ),
            DiscoveryPolicyVerdict::BlockedByMdm
        );
    }
}
