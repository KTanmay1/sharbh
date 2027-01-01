//! Phase 3 split-plane BYOK inference route guard, child env sanitizer, and coalesced registry gate (`ADR-0034`).

use serde::{Deserialize, Serialize};
use srx_proto::{is_bidi_override, is_invisible_format};
use std::collections::{BTreeMap, BTreeSet};

/// Inference paths allowed across the isolated BYOK proxy socket.
pub const ALLOWED_INFERENCE_PATHS: &[&str] = &[
    "/v1/messages",
    "/v1/responses",
    "/v1/chat/completions",
    "/api/v1/chat/completions",
    "/v1beta/openai/chat/completions",
];

/// Exfiltration-prone API prefixes denied unconditionally on the BYOK socket.
pub const BLOCKED_EXFIL_PREFIXES: &[&str] = &[
    "/v1/files",
    "/v1/uploads",
    "/v1/batches",
    "/api/v1/files",
    "/api/v1/uploads",
    "/api/v1/batches",
    "/v1beta/openai/files",
    "/v1beta/openai/uploads",
    "/v1beta/openai/batches",
    "/v1beta/files",
    "/upload/v1beta/files",
];

/// Maximum suspended connections allowed while coalescing Denial-to-Cedar requests.
pub const MAX_COALESCED_DENIAL_WAITS: usize = 8;

/// Environment variables stripped before spawning untrusted tool child processes.
pub const SENSITIVE_BYOK_ENV_KEYS: &[&str] = &[
    "SRX_BYOK_SOCK",
    "SRX_PROXY_SOCK",
    "SRX_BYOK_TOKEN",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
];

/// Outcome of validating an HTTP request against the BYOK inference allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ByokRouteDecision {
    Allow,
    Deny { reason: String },
}

/// Validates that `method` and `raw_path` target only allowed BYOK inference endpoints.
pub fn validate_byok_inference_route(method: &str, raw_path: &str) -> ByokRouteDecision {
    if !method.eq_ignore_ascii_case("POST") {
        return ByokRouteDecision::Deny {
            reason: "only POST inference methods are allowed".to_owned(),
        };
    }
    if raw_path.is_empty()
        || raw_path.contains('?')
        || raw_path.contains('#')
        || raw_path.contains(';')
        || raw_path.contains('\\')
        || raw_path.contains("..")
        || raw_path.contains("//")
        || raw_path.contains('%')
        || raw_path.chars().any(|c| {
            c.is_whitespace() || c.is_control() || is_bidi_override(c) || is_invisible_format(c)
        })
    {
        return ByokRouteDecision::Deny {
            reason: "malformed or smuggled inference path".to_owned(),
        };
    }
    if BLOCKED_EXFIL_PREFIXES
        .iter()
        .any(|prefix| raw_path.starts_with(prefix))
    {
        return ByokRouteDecision::Deny {
            reason: "blocked exfiltration endpoint".to_owned(),
        };
    }
    if ALLOWED_INFERENCE_PATHS.contains(&raw_path) {
        ByokRouteDecision::Allow
    } else {
        ByokRouteDecision::Deny {
            reason: "path not in BYOK inference allowlist".to_owned(),
        }
    }
}

/// Removes sensitive proxy/socket/API-key variables and any entry containing vault secret bytes.
pub fn sanitize_tool_child_env(
    parent_env: &[(String, String)],
    extra_blocked_keys: &[&str],
    vault_secrets: &[&str],
) -> Vec<(String, String)> {
    parent_env
        .iter()
        .filter(|(k, v)| {
            let blocked_default = SENSITIVE_BYOK_ENV_KEYS
                .iter()
                .any(|b| k.eq_ignore_ascii_case(b));
            let blocked_extra = extra_blocked_keys.iter().any(|b| k.eq_ignore_ascii_case(b));
            let leaks_secret = vault_secrets
                .iter()
                .filter(|s| !s.is_empty())
                .any(|s| v.contains(s) || k.contains(s));
            !blocked_default && !blocked_extra && !leaks_secret
        })
        .cloned()
        .collect()
}

/// Outcome of validating a package-registry mount passed into a tool sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryMountDecision {
    Allow,
    Deny { reason: String },
}

/// Ensures only read-only, lockfile-filtered registry subsets mount into tool sandboxes.
pub fn validate_registry_mount_path(
    host_path: &str,
    read_only: bool,
    lockfile_filtered: bool,
) -> RegistryMountDecision {
    if host_path.is_empty()
        || host_path
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c) || is_invisible_format(c))
    {
        return RegistryMountDecision::Deny {
            reason: "malformed registry mount path".to_owned(),
        };
    }
    let normalized = host_path.replace('\\', "/").to_ascii_lowercase();
    let trimmed_root = if let Some(rest) = normalized.strip_prefix('/') {
        rest
    } else {
        let bytes = normalized.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/'
        {
            &normalized[3..]
        } else {
            return RegistryMountDecision::Deny {
                reason: "registry mount path must be canonical without traversal or empty segments"
                    .to_owned(),
            };
        }
    };
    if trimmed_root.is_empty()
        || trimmed_root
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return RegistryMountDecision::Deny {
            reason: "registry mount path must be canonical without traversal or empty segments"
                .to_owned(),
        };
    }
    if normalized.contains(".cargo/registry")
        || normalized.contains(".cargo/git")
        || normalized.contains("/.npm")
        || normalized.ends_with(".npm")
        || normalized.contains(".cache/uv")
        || normalized.contains(".cache/pip")
    {
        return RegistryMountDecision::Deny {
            reason: "raw host package cache mount is forbidden".to_owned(),
        };
    }
    if !read_only {
        return RegistryMountDecision::Deny {
            reason: "registry mount must be read-only".to_owned(),
        };
    }
    if !lockfile_filtered {
        return RegistryMountDecision::Deny {
            reason: "registry mount must be lockfile-filtered".to_owned(),
        };
    }
    RegistryMountDecision::Allow
}

/// Scoped Denial-to-Cedar grant key `(scheme, host, path_prefix, http_method)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CedarGrantScope {
    pub scheme: String,
    pub host: String,
    pub path_prefix: String,
    pub http_method: String,
}

/// Decision returned by [`CoalescedRegistryGate::request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoalescedGateOutcome {
    Queued {
        wait_id: u64,
        total_suspended: usize,
    },
    Approved,
    FailClosedCi,
    QueueCapExceeded,
}

/// Bounded coalescing gate for uncached package-registry Denial-to-Cedar prompts.
#[derive(Debug, Default)]
pub struct CoalescedRegistryGate {
    ci_non_interactive: bool,
    next_wait_id: u64,
    suspended_count: usize,
    approved_scopes: BTreeSet<CedarGrantScope>,
    waiting: BTreeMap<CedarGrantScope, Vec<u64>>,
}

impl CoalescedRegistryGate {
    /// Creates a new gate; non-interactive CI fails closed with zero wait.
    pub fn new(ci_non_interactive: bool) -> Self {
        Self {
            ci_non_interactive,
            next_wait_id: 1,
            suspended_count: 0,
            approved_scopes: BTreeSet::new(),
            waiting: BTreeMap::new(),
        }
    }

    /// Number of currently suspended requests across all scopes.
    pub const fn suspended_count(&self) -> usize {
        self.suspended_count
    }

    /// Evaluates one outbound registry request against approved scopes and wait caps.
    pub fn request(&mut self, scope: CedarGrantScope) -> CoalescedGateOutcome {
        if self.approved_scopes.contains(&scope) {
            return CoalescedGateOutcome::Approved;
        }
        if self.ci_non_interactive {
            return CoalescedGateOutcome::FailClosedCi;
        }
        if self.suspended_count >= MAX_COALESCED_DENIAL_WAITS {
            return CoalescedGateOutcome::QueueCapExceeded;
        }
        let wait_id = self.next_wait_id;
        self.next_wait_id = self.next_wait_id.saturating_add(1);
        self.suspended_count = self.suspended_count.saturating_add(1);
        self.waiting.entry(scope).or_default().push(wait_id);
        CoalescedGateOutcome::Queued {
            wait_id,
            total_suspended: self.suspended_count,
        }
    }

    /// Records a scoped Cedar grant and releases every coalesced waiter matching `scope`.
    pub fn approve_scope(&mut self, scope: &CedarGrantScope) -> Vec<u64> {
        self.approved_scopes.insert(scope.clone());
        let released = self.waiting.remove(scope).unwrap_or_default();
        self.suspended_count = self.suspended_count.saturating_sub(released.len());
        released
    }
}
