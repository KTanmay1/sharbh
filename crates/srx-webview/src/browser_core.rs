//! Pure Layer 0 headless browser protocol core (`design/apps.md` §2, Wave 1C).
//!
//! Compiles on `wasm32-unknown-unknown --no-default-features --lib` with zero `srx-*` crates,
//! zero `TrustedChromeVault` custody, and fail-closed defaults (`AirgapDenyGuard`, `DenyAllGate`,
//! `LinearFallbackRedactor`, `StaticClock`, `NoopTelemetrySink`).

use crate::hooks::{
    BrowserHooks, EngineDiagEvent, EngineEffectIntent, PolicyDecision, is_invisible_format,
};
use crate::mcp_ui::{McpUiFrameGrant, McpUiFrameRequest, validate_mcp_ui_frame};
use crate::pdf::{PdfPreviewOutput, render_pdf_visual_preview_with_redactor};
use crate::plugin_frame::{PluginUiFrameGrant, PluginUiFrameSpec, validate_plugin_ui_frame_mount};
use crate::preview::{
    LinkPreviewCard, LinkPreviewRequest, PinnedPreviewTarget, extract_url_host, extract_url_origin,
    sanitize_link_preview_card_with_redactor, validate_link_preview_core,
};
use crate::types::{
    BrowserProfileId, ElementRef, MAX_ACCESSIBLE_NAME_BYTES, WebviewError,
    parse_element_handle_index,
};
use crate::vault::is_vault_domain_blocked;
use core::net::IpAddr;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Maximum isolated profiles retained inside one [`BrowserCoreEngine`].
pub const MAX_CORE_PROFILES: usize = 64;
/// Maximum `@eN` handles retained per profile snapshot.
pub const MAX_CORE_SNAPSHOT_REFS: usize = 512;

#[derive(Debug, Default)]
struct CoreProfileState {
    frame_epoch: u64,
    elements: Vec<ElementRef>,
}

/// Fail-closed pure Layer 0 browser state machine (`wasm32`-clean, zero OS I/O).
pub struct BrowserCoreEngine {
    hooks: BrowserHooks,
    extra_vault_blocked: Vec<String>,
    profiles: Mutex<BTreeMap<String, CoreProfileState>>,
}

impl Default for BrowserCoreEngine {
    fn default() -> Self {
        Self::new(BrowserHooks::default())
    }
}

impl BrowserCoreEngine {
    /// Creates a new Layer 0 browser engine with injected fail-closed host hooks.
    pub fn new(hooks: BrowserHooks) -> Self {
        Self {
            hooks,
            extra_vault_blocked: Vec::new(),
            profiles: Mutex::new(BTreeMap::new()),
        }
    }

    /// Extends the vault-domain blocklist with organization-specific domains.
    pub fn with_extra_vault_blocked(mut self, domains: Vec<String>) -> Self {
        self.extra_vault_blocked = domains;
        self
    }

    /// Registers an isolated browser profile partition.
    pub fn open_profile(&self, profile: &BrowserProfileId) -> Result<(), WebviewError> {
        let valid = BrowserProfileId::parse(profile.as_str())?;
        let mut map = self
            .profiles
            .lock()
            .map_err(|_| WebviewError::Storage("browser core lock poisoned".to_owned()))?;
        if !map.contains_key(valid.as_str()) && map.len() >= MAX_CORE_PROFILES {
            return Err(WebviewError::Storage(format!(
                "profile limit reached ({MAX_CORE_PROFILES})"
            )));
        }
        map.entry(valid.0).or_default();
        Ok(())
    }

    /// Checks navigation URL against the vault blocklist and injected [`crate::hooks::EgressGuard`].
    pub fn check_navigation(&self, url: &str, ip: Option<IpAddr>) -> Result<String, WebviewError> {
        let origin = extract_url_origin(url)?;
        if is_vault_domain_blocked(url, &self.extra_vault_blocked)? {
            self.hooks.telemetry.record_event(EngineDiagEvent {
                code: "WEBVIEW-VAULT-BLOCKED",
                message: format!("blocked navigation to vault domain: {origin}"),
            });
            return Err(WebviewError::VaultDomainBlocked(origin));
        }
        let host = extract_url_host(url)?;
        if self.hooks.egress.check_egress(&host, ip) != PolicyDecision::Allow {
            return Err(WebviewError::SsrfDenied {
                target: origin,
                rule: "egress_guard_denied".to_owned(),
            });
        }
        Ok(origin)
    }

    /// Advances the profile's monotonic `frame_epoch` and mints sanitized `@eN` handles.
    pub fn navigate_and_snapshot(
        &self,
        profile: &BrowserProfileId,
        url: &str,
        ip: Option<IpAddr>,
        raw_elements: &[(String, String)],
    ) -> Result<(u64, Vec<ElementRef>), WebviewError> {
        let origin = self.check_navigation(url, ip)?;
        if self
            .hooks
            .policy
            .authorize(&EngineEffectIntent::Navigate { origin })
            != PolicyDecision::Allow
        {
            return Err(WebviewError::ApprovalRequired(
                "policy gate denied navigation".to_owned(),
            ));
        }
        if raw_elements.len() > MAX_CORE_SNAPSHOT_REFS {
            return Err(WebviewError::Ipc(format!(
                "element snapshot exceeds {MAX_CORE_SNAPSHOT_REFS} refs"
            )));
        }
        let valid = BrowserProfileId::parse(profile.as_str())?;
        let mut map = self
            .profiles
            .lock()
            .map_err(|_| WebviewError::Storage("browser core lock poisoned".to_owned()))?;
        let state = map
            .get_mut(valid.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(valid.0.clone()))?;
        state.frame_epoch = state.frame_epoch.saturating_add(1);
        let epoch = state.frame_epoch;
        let mut refs = Vec::with_capacity(raw_elements.len());
        for (idx, (role, name)) in raw_elements.iter().enumerate() {
            let clean_role = self.scrub_bounded(role, 64);
            let clean_name = self.scrub_bounded(name, MAX_ACCESSIBLE_NAME_BYTES);
            refs.push(ElementRef {
                handle: format!("@e{}", idx + 1),
                frame_epoch: epoch,
                role: clean_role,
                accessible_name: clean_name,
            });
        }
        state.elements.clone_from(&refs);
        self.hooks
            .telemetry
            .record_metric("browser.snapshot_epoch", epoch);
        Ok((epoch, refs))
    }

    /// Validates that an `@eN` reference matches the profile's active `frame_epoch`.
    pub fn validate_element_ref(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
    ) -> Result<ElementRef, WebviewError> {
        let idx = parse_element_handle_index(&target.handle)?;
        let valid = BrowserProfileId::parse(profile.as_str())?;
        let map = self
            .profiles
            .lock()
            .map_err(|_| WebviewError::Storage("browser core lock poisoned".to_owned()))?;
        let state = map
            .get(valid.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(valid.0.clone()))?;
        if target.frame_epoch != state.frame_epoch {
            return Err(WebviewError::StaleElementEpoch {
                expected: state.frame_epoch,
                got: target.frame_epoch,
            });
        }
        state
            .elements
            .get(idx - 1)
            .cloned()
            .ok_or_else(|| WebviewError::ElementNotFound(target.handle.clone()))
    }

    /// Validates a link preview request using the injected [`crate::hooks::EgressGuard`].
    pub fn validate_preview(
        &self,
        req: &LinkPreviewRequest,
    ) -> Result<PinnedPreviewTarget, WebviewError> {
        validate_link_preview_core(req, self.hooks.egress.as_ref())
    }

    /// Sanitizes link preview text through the injected [`crate::hooks::SecretRedactor`].
    pub fn sanitize_card(&self, url: &str, title: &str, description: &str) -> LinkPreviewCard {
        sanitize_link_preview_card_with_redactor(
            url,
            title,
            description,
            self.hooks.redactor.as_ref(),
        )
    }

    /// Inspects a PDF payload with active-directive rejection and injected secret redaction.
    pub fn inspect_pdf(
        &self,
        pdf_bytes: &[u8],
        page_index: usize,
        width: u32,
        height: u32,
    ) -> Result<PdfPreviewOutput, WebviewError> {
        render_pdf_visual_preview_with_redactor(
            pdf_bytes,
            page_index,
            width,
            height,
            self.hooks.redactor.as_ref(),
        )
    }

    /// Validates a third-party plugin `ui://` mount specification.
    pub fn validate_plugin_frame(
        &self,
        spec: &PluginUiFrameSpec,
    ) -> Result<PluginUiFrameGrant, WebviewError> {
        validate_plugin_ui_frame_mount(spec)
    }

    /// Validates an MCP Apps `ui://` HTML frame mount request.
    pub fn validate_mcp_frame(
        &self,
        req: &McpUiFrameRequest,
    ) -> Result<McpUiFrameGrant, WebviewError> {
        validate_mcp_ui_frame(req)
    }

    /// Returns the injected clock timestamp in nanoseconds.
    pub fn now_ns(&self) -> u64 {
        self.hooks.clock.now_ns()
    }

    fn scrub_bounded(&self, raw: &str, max_bytes: usize) -> String {
        let cleaned: String = raw
            .chars()
            .filter(|c| !c.is_control() && !is_invisible_format(*c))
            .collect();
        let outcome = self.hooks.redactor.redact_str(&cleaned);
        let trimmed = outcome.text.trim();
        if trimmed.len() <= max_bytes {
            return trimmed.to_owned();
        }
        let mut end = max_bytes;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_owned()
    }
}
