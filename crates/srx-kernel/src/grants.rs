//! Signed `ScheduledGrantV1` contracts and canonical binary verification helpers (`ADR-0046`).

use crate::{
    EgressTier, KernelError, LinearSecretMatcher, SandboxTier, is_bidi_override,
    is_invisible_format,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use srx_proto::{MAX_GRANT_KEY_ID_BYTES, ScheduledGrantDepClass, ScheduledGrantKind};
use subtle::ConstantTimeEq;

/// Domain-separation prefix for Ed25519 `ScheduledGrantV1` signatures.
pub const SCHEDULED_GRANT_DOMAIN: &[u8] = b"srx.scheduled_grant.v1\0";

/// Domain-separation prefix for deterministic `ScheduledGrantV1` identifier derivation.
pub const SCHEDULED_GRANT_ID_DOMAIN: &[u8] = b"srx.scheduled_grant_id.v1\0";

/// Exact count of declarative external `Interop` entries in `FF-037`.
pub const MANAGED_CLI_CATALOG_COUNT: usize = 31;

/// Pure static descriptor for one `FF-037` managed CLI entry (zero upward deps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedCliDescriptor {
    pub slug: &'static str,
    pub display_name: &'static str,
    pub interop_kind: &'static str,
    pub binary_name: &'static str,
}

const fn cli_desc(
    slug: &'static str,
    display_name: &'static str,
    interop_kind: &'static str,
    binary_name: &'static str,
) -> ManagedCliDescriptor {
    ManagedCliDescriptor {
        slug,
        display_name,
        interop_kind,
        binary_name,
    }
}

static MANAGED_CLI_DESCRIPTORS: [ManagedCliDescriptor; MANAGED_CLI_CATALOG_COUNT] = [
    cli_desc("claude-code", "Claude Code", "acp", "claude"),
    cli_desc("codex-cli", "Codex CLI", "acp", "codex"),
    cli_desc("gemini-cli", "Gemini CLI", "acp", "gemini"),
    cli_desc("opencode", "OpenCode", "acp", "opencode"),
    cli_desc("aider", "Aider", "cli", "aider"),
    cli_desc("goose", "Goose", "acp", "goose"),
    cli_desc("amp-cli", "Amp CLI", "acp", "amp"),
    cli_desc("qwen-code", "Qwen Code", "acp", "qwen"),
    cli_desc("cline-cli", "Cline CLI", "cli", "cline"),
    cli_desc("roo-cli", "Roo CLI", "cli", "roo"),
    cli_desc("copilot-cli", "GitHub Copilot CLI", "acp", "copilot"),
    cli_desc("amazon-q", "Amazon Q Developer CLI", "cli", "q"),
    cli_desc("kiro-cli", "Kiro CLI", "acp", "kiro"),
    cli_desc("cursor-agent", "Cursor Agent CLI", "acp", "cursor-agent"),
    cli_desc("augments-cli", "Augment CLI", "cli", "auggie"),
    cli_desc("factory-droid", "Factory Droid", "acp", "droid"),
    cli_desc("crush-cli", "Crush CLI", "cli", "crush"),
    cli_desc("plandex", "Plandex", "cli", "plandex"),
    cli_desc("swe-agent", "SWE-agent", "cli", "sweagent"),
    cli_desc("openhands", "OpenHands CLI", "cli", "openhands"),
    cli_desc("mentat", "Mentat", "cli", "mentat"),
    cli_desc("gpt-engineer", "GPT Engineer", "cli", "gpte"),
    cli_desc("devin-cli", "Devin CLI", "acp", "devin"),
    cli_desc("jules-cli", "Jules CLI", "cli", "jules"),
    cli_desc("warp-oz", "Warp Agent CLI", "cli", "oz"),
    cli_desc("zed-acp", "Zed ACP Bridge", "acp", "zed-acp"),
    cli_desc("goose-mcp", "Goose MCP Helper", "cli", "goose-mcp"),
    cli_desc("continue-cli", "Continue CLI", "acp", "cn"),
    cli_desc("cody-cli", "Cody CLI", "cli", "cody"),
    cli_desc("tabby-cli", "Tabby CLI", "cli", "tabby"),
    cli_desc("kilo-cli", "Kilo Code CLI", "cli", "kilo"),
];

/// Returns the static `31` declarative `FF-037` CLI descriptors for `L0` status RPCs.
#[must_use]
pub fn builtin_managed_cli_descriptors() -> &'static [ManagedCliDescriptor] {
    &MANAGED_CLI_DESCRIPTORS
}

/// Derives a deterministic 16-byte `grant_id` from immutable grant inputs via BLAKE3.
#[must_use]
pub fn derive_scheduled_grant_id(
    automation_id: &[u8; 16],
    workspace_id: &[u8; 16],
    prompt_blake3: &[u8; 32],
    allowed_tools_blake3: &[u8; 32],
    not_before_ns: i64,
    expires_ns: i64,
    issuer_pubkey: &[u8; 32],
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SCHEDULED_GRANT_ID_DOMAIN);
    hasher.update(automation_id);
    hasher.update(workspace_id);
    hasher.update(prompt_blake3);
    hasher.update(allowed_tools_blake3);
    hasher.update(&not_before_ns.to_le_bytes());
    hasher.update(&expires_ns.to_le_bytes());
    hasher.update(issuer_pubkey);
    let hash = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

/// Supported canonical binary schema version for [`ScheduledGrantV1`].
pub const SCHEDULED_GRANT_SCHEMA_VER: u16 = 1;

/// Maximum number of pinned edge endpoint IDs per grant.
pub const MAX_GRANT_ENDPOINTS: usize = 16;

/// Maximum number of allowlisted model names per grant.
pub const MAX_GRANT_MODELS: usize = 16;

/// Maximum UTF-8 byte length of one model name in `model_allowlist`.
pub const MAX_GRANT_MODEL_BYTES: usize = 128;

/// Maximum canonical binary byte length of one signed [`ScheduledGrantV1`] payload.
pub const MAX_SCHEDULED_GRANT_BYTES: usize = 8 * 1024;

/// Maximum TTL for a `RepoScoped` scheduled grant (`7 days`).
pub const MAX_GRANT_TTL_REPO_SCOPED_NS: i64 = 7 * 24 * 3_600 * 1_000_000_000;

/// Maximum TTL for an `ExternalOnly` scheduled grant (`24 hours`).
pub const MAX_GRANT_TTL_EXTERNAL_ONLY_NS: i64 = 24 * 3_600 * 1_000_000_000;

/// Unsigned canonical payload for an Ed25519-signed scheduled automation grant (`ADR-0046`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledGrantV1 {
    pub grant_id: [u8; 16],
    pub automation_id: [u8; 16],
    pub workspace_id: [u8; 16],
    #[serde(default)]
    pub grant_kind: ScheduledGrantKind,
    pub dep_class: ScheduledGrantDepClass,
    pub issuer_key_id: String,
    pub revocation_epoch: u64,
    #[serde(default)]
    pub repo_root_blake3: [u8; 32],
    pub repo_head_oid: Vec<u8>,
    #[serde(default)]
    pub scoped_paths_blake3: [u8; 32],
    pub allow_head_drift: bool,
    pub prompt_blake3: [u8; 32],
    pub allowed_tools_blake3: [u8; 32],
    #[serde(default)]
    pub allowed_endpoint_ids: Vec<[u8; 16]>,
    #[serde(default)]
    pub model_allowlist: Vec<String>,
    #[serde(default)]
    pub max_action_risk: u8,
    pub max_runs: u64,
    pub max_usd_per_day_micro_usd: u64,
    pub max_usd_total_micro_usd: u64,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub not_before_ns: i64,
    pub expires_ns: i64,
}

impl ScheduledGrantV1 {
    /// Returns the effective `ActionRisk` ceiling; `allow_head_drift == true` clamps to `ReadOnly` (`0`).
    #[must_use]
    pub const fn effective_max_action_risk(&self) -> u8 {
        if self.allow_head_drift {
            0
        } else {
            self.max_action_risk
        }
    }

    /// Validates identifiers, bounds, sorting/dedup, sandbox floor, TTL cap, and `K-INV-12` hygiene.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.grant_id == [0u8; 16] {
            return Err(KernelError::Storage(
                "scheduled grant_id must not be all-zero".to_owned(),
            ));
        }
        if self.automation_id == [0u8; 16] {
            return Err(KernelError::Storage(
                "scheduled automation_id must not be all-zero".to_owned(),
            ));
        }
        if self.workspace_id == [0u8; 16] {
            return Err(KernelError::Storage(
                "scheduled workspace_id must not be all-zero".to_owned(),
            ));
        }
        if self.prompt_blake3 == [0u8; 32] {
            return Err(KernelError::Storage(
                "scheduled prompt_blake3 must not be all-zero".to_owned(),
            ));
        }
        if self.allowed_tools_blake3 == [0u8; 32] {
            return Err(KernelError::Storage(
                "scheduled allowed_tools_blake3 must not be all-zero".to_owned(),
            ));
        }
        if self.issuer_key_id.is_empty() || self.issuer_key_id.len() > MAX_GRANT_KEY_ID_BYTES {
            return Err(KernelError::Storage(format!(
                "scheduled issuer_key_id must be 1..={MAX_GRANT_KEY_ID_BYTES} bytes"
            )));
        }
        if !self.issuer_key_id.is_ascii()
            || self.issuer_key_id.chars().any(|c| {
                c.is_control() || c.is_whitespace() || is_invisible_format(c) || is_bidi_override(c)
            })
        {
            return Err(KernelError::Storage(
                "scheduled issuer_key_id must be printable ASCII without whitespace or controls"
                    .to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::new();
        if !matcher
            .find_matches(self.issuer_key_id.as_bytes())
            .is_empty()
        {
            return Err(KernelError::Storage(
                "scheduled issuer_key_id contains potential secret material".to_owned(),
            ));
        }
        if !matches!(self.repo_head_oid.len(), 20 | 32)
            || self.repo_head_oid.iter().all(|&b| b == 0)
        {
            return Err(KernelError::Storage(
                "scheduled repo_head_oid must be a non-zero 20-byte or 32-byte digest".to_owned(),
            ));
        }
        if self.allowed_endpoint_ids.len() > MAX_GRANT_ENDPOINTS {
            return Err(KernelError::Storage(format!(
                "scheduled allowed_endpoint_ids must have <= {MAX_GRANT_ENDPOINTS} entries"
            )));
        }
        for pair in self.allowed_endpoint_ids.windows(2) {
            if pair[0] >= pair[1] {
                return Err(KernelError::Storage(
                    "scheduled allowed_endpoint_ids must be strictly sorted and deduplicated"
                        .to_owned(),
                ));
            }
        }
        if self.model_allowlist.len() > MAX_GRANT_MODELS {
            return Err(KernelError::Storage(format!(
                "scheduled model_allowlist must have <= {MAX_GRANT_MODELS} entries"
            )));
        }
        for (idx, model) in self.model_allowlist.iter().enumerate() {
            if model.is_empty() || model.len() > MAX_GRANT_MODEL_BYTES {
                return Err(KernelError::Storage(format!(
                    "scheduled model_allowlist entry must be 1..={MAX_GRANT_MODEL_BYTES} bytes"
                )));
            }
            if !model.is_ascii()
                || model.chars().any(|c| {
                    c.is_control()
                        || c.is_whitespace()
                        || is_invisible_format(c)
                        || is_bidi_override(c)
                })
            {
                return Err(KernelError::Storage(
                    "scheduled model_allowlist entry must be printable ASCII without whitespace"
                        .to_owned(),
                ));
            }
            if !matcher.find_matches(model.as_bytes()).is_empty() {
                return Err(KernelError::Storage(
                    "scheduled model_allowlist entry contains potential secret material".to_owned(),
                ));
            }
            if idx > 0 && self.model_allowlist[idx - 1].as_str() >= model.as_str() {
                return Err(KernelError::Storage(
                    "scheduled model_allowlist must be strictly sorted and deduplicated".to_owned(),
                ));
            }
        }
        if self.max_action_risk > 4 {
            return Err(KernelError::Storage(
                "scheduled max_action_risk must be in 0..=4".to_owned(),
            ));
        }
        if self.max_runs < 1 {
            return Err(KernelError::Storage(
                "scheduled max_runs must be at least 1".to_owned(),
            ));
        }
        if self.max_usd_per_day_micro_usd > self.max_usd_total_micro_usd {
            return Err(KernelError::Storage(
                "scheduled max_usd_per_day_micro_usd exceeds max_usd_total_micro_usd".to_owned(),
            ));
        }
        // In Sharbh's SandboxTier ordering, Tier1MicroVm (1) is strongest and Tier3WorktreeOnly (3) is weakest.
        if !matches!(
            self.sandbox_tier,
            SandboxTier::Tier1MicroVm | SandboxTier::Tier2OsSandbox
        ) {
            return Err(KernelError::Storage(
                "scheduled sandbox_tier must be Tier1MicroVm or Tier2OsSandbox".to_owned(),
            ));
        }
        if self.not_before_ns < 0 {
            return Err(KernelError::Storage(
                "scheduled not_before_ns must be non-negative".to_owned(),
            ));
        }
        if self.expires_ns <= self.not_before_ns {
            return Err(KernelError::Storage(
                "scheduled expires_ns must exceed not_before_ns".to_owned(),
            ));
        }
        let ttl_ns = self
            .expires_ns
            .checked_sub(self.not_before_ns)
            .ok_or_else(|| KernelError::Storage("scheduled grant TTL overflow".to_owned()))?;
        let ttl_cap = match self.dep_class {
            ScheduledGrantDepClass::RepoScoped => MAX_GRANT_TTL_REPO_SCOPED_NS,
            ScheduledGrantDepClass::ExternalOnly => MAX_GRANT_TTL_EXTERNAL_ONLY_NS,
        };
        if ttl_ns > ttl_cap {
            return Err(KernelError::Storage(format!(
                "scheduled grant TTL {ttl_ns} ns exceeds {} cap {ttl_cap} ns",
                self.dep_class.as_str()
            )));
        }
        Ok(())
    }

    /// Returns domain-separated canonical little-endian binary bytes for Ed25519 signing.
    ///
    /// Uses fixed-width integer encodings with `u16_le` variable lengths to avoid IEEE-754
    /// precision loss on `i64` Unix nanosecond timestamps.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.validate()?;
        let mut out = Vec::with_capacity(256 + self.model_allowlist.len() * 32);
        out.extend_from_slice(SCHEDULED_GRANT_DOMAIN);
        out.extend_from_slice(&SCHEDULED_GRANT_SCHEMA_VER.to_le_bytes());
        out.extend_from_slice(&self.grant_id);
        out.extend_from_slice(&self.automation_id);
        out.extend_from_slice(&self.workspace_id);
        out.push(self.grant_kind.as_u8());
        out.push(self.dep_class.as_u8());
        let key_id_len = u16::try_from(self.issuer_key_id.len()).map_err(|_| {
            KernelError::Storage("scheduled issuer_key_id length exceeds u16".to_owned())
        })?;
        out.extend_from_slice(&key_id_len.to_le_bytes());
        out.extend_from_slice(self.issuer_key_id.as_bytes());
        out.extend_from_slice(&self.revocation_epoch.to_le_bytes());
        out.extend_from_slice(&self.repo_root_blake3);
        let head_len = u8::try_from(self.repo_head_oid.len()).map_err(|_| {
            KernelError::Storage("scheduled repo_head_oid length exceeds u8".to_owned())
        })?;
        out.push(head_len);
        out.extend_from_slice(&self.repo_head_oid);
        out.extend_from_slice(&self.scoped_paths_blake3);
        out.push(u8::from(self.allow_head_drift));
        out.extend_from_slice(&self.prompt_blake3);
        out.extend_from_slice(&self.allowed_tools_blake3);
        let ep_count = u16::try_from(self.allowed_endpoint_ids.len()).map_err(|_| {
            KernelError::Storage("scheduled allowed_endpoint_ids count exceeds u16".to_owned())
        })?;
        out.extend_from_slice(&ep_count.to_le_bytes());
        for ep in &self.allowed_endpoint_ids {
            out.extend_from_slice(ep);
        }
        out.push(self.max_action_risk);
        let model_count = u16::try_from(self.model_allowlist.len()).map_err(|_| {
            KernelError::Storage("scheduled model_allowlist count exceeds u16".to_owned())
        })?;
        out.extend_from_slice(&model_count.to_le_bytes());
        for model in &self.model_allowlist {
            let model_len = u16::try_from(model.len()).map_err(|_| {
                KernelError::Storage(
                    "scheduled model_allowlist entry length exceeds u16".to_owned(),
                )
            })?;
            out.extend_from_slice(&model_len.to_le_bytes());
            out.extend_from_slice(model.as_bytes());
        }
        out.extend_from_slice(&self.max_runs.to_le_bytes());
        out.extend_from_slice(&self.max_usd_per_day_micro_usd.to_le_bytes());
        out.extend_from_slice(&self.max_usd_total_micro_usd.to_le_bytes());
        out.push(self.sandbox_tier as u8);
        out.push(self.egress_tier as u8);
        out.extend_from_slice(&self.not_before_ns.to_le_bytes());
        out.extend_from_slice(&self.expires_ns.to_le_bytes());
        if out.len() > MAX_SCHEDULED_GRANT_BYTES {
            return Err(KernelError::Storage(format!(
                "scheduled grant canonical bytes exceed {MAX_SCHEDULED_GRANT_BYTES} bytes"
            )));
        }
        Ok(out)
    }
}

/// Validates that an Ed25519 verifying key is non-zero and not a small-order weak key.
pub fn validate_grant_pubkey(bytes: &[u8; 32]) -> Result<VerifyingKey, KernelError> {
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(KernelError::Storage(
            "scheduled grant issuer_pubkey must not be all-zero".to_owned(),
        ));
    }
    let vk = VerifyingKey::from_bytes(bytes).map_err(|_| {
        KernelError::Storage("scheduled grant issuer_pubkey is not a valid Ed25519 key".to_owned())
    })?;
    if vk.is_weak() {
        return Err(KernelError::Storage(
            "scheduled grant issuer_pubkey is a weak small-order Ed25519 key".to_owned(),
        ));
    }
    Ok(vk)
}

/// Ed25519-signed envelope around [`ScheduledGrantV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedScheduledGrantV1 {
    pub grant: ScheduledGrantV1,
    pub issuer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedScheduledGrantV1 {
    /// Signs a validated [`ScheduledGrantV1`] with `signing_key`.
    pub fn sign(grant: ScheduledGrantV1, signing_key: &SigningKey) -> Result<Self, KernelError> {
        let issuer_pubkey = signing_key.verifying_key().to_bytes();
        let _ = validate_grant_pubkey(&issuer_pubkey)?;
        let msg = grant.canonical_signing_bytes()?;
        let sig: Signature = signing_key.sign(&msg);
        Ok(Self {
            grant,
            issuer_pubkey,
            signature: sig.to_bytes().to_vec(),
        })
    }

    /// Verifies signature, issuer key pin, bounds, and validity window at `now_ns`.
    pub fn verify(&self, expected_pubkey: &[u8; 32], now_ns: i64) -> Result<(), KernelError> {
        if !bool::from(self.issuer_pubkey.ct_eq(expected_pubkey)) {
            return Err(KernelError::Storage(
                "scheduled grant issuer_pubkey does not match expected key".to_owned(),
            ));
        }
        let vk = validate_grant_pubkey(&self.issuer_pubkey)?;
        let sig_bytes: [u8; 64] = self.signature.as_slice().try_into().map_err(|_| {
            KernelError::Storage("scheduled grant signature must be 64 bytes".to_owned())
        })?;
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = self.grant.canonical_signing_bytes()?;
        vk.verify_strict(&msg, &sig).map_err(|_| {
            KernelError::Storage("scheduled grant Ed25519 signature verification failed".to_owned())
        })?;
        if now_ns < self.grant.not_before_ns || now_ns >= self.grant.expires_ns {
            return Err(KernelError::Storage(
                "scheduled grant is outside its validity window".to_owned(),
            ));
        }
        Ok(())
    }

    /// Checks whether `live_head_oid` satisfies the grant's `repo_head_oid` pin.
    pub fn check_head_pin(&self, live_head_oid: &[u8]) -> Result<(), KernelError> {
        if !self.grant.allow_head_drift && self.grant.repo_head_oid.as_slice() != live_head_oid {
            return Err(KernelError::Storage(
                "scheduled grant denied due to repository HEAD drift".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_grant(dep_class: ScheduledGrantDepClass) -> ScheduledGrantV1 {
        let now = 1_700_000_000_000_000_001i64;
        ScheduledGrantV1 {
            grant_id: [0x11; 16],
            automation_id: [0x22; 16],
            workspace_id: [0x33; 16],
            grant_kind: ScheduledGrantKind::Timer,
            dep_class,
            issuer_key_id: "operator-key-01".to_owned(),
            revocation_epoch: 0,
            repo_root_blake3: [0x12; 32],
            repo_head_oid: vec![0xAB; 20],
            scoped_paths_blake3: [0x13; 32],
            allow_head_drift: false,
            prompt_blake3: [0x44; 32],
            allowed_tools_blake3: [0x55; 32],
            allowed_endpoint_ids: vec![[0x01; 16], [0x02; 16]],
            model_allowlist: vec!["claude-sonnet".to_owned(), "gemini-pro".to_owned()],
            max_action_risk: 2,
            max_runs: 10,
            max_usd_per_day_micro_usd: 1_000_000,
            max_usd_total_micro_usd: 2_000_000,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            not_before_ns: now,
            expires_ns: now + 3_600_000_000_000,
        }
    }

    #[test]
    fn sign_verify_window_head_pin_and_nanosecond_precision() -> Result<(), KernelError> {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let grant = sample_grant(ScheduledGrantDepClass::RepoScoped);
        let now = grant.not_before_ns;
        let signed = SignedScheduledGrantV1::sign(grant.clone(), &sk)?;

        signed.verify(&pk, now)?;
        signed.verify(&pk, grant.expires_ns - 1)?;
        assert!(signed.verify(&pk, now - 1).is_err());
        assert!(signed.verify(&pk, grant.expires_ns).is_err());

        // Single-nanosecond flip must change canonical LE bytes (no IEEE-754 drift).
        let mut ns_flipped = grant.clone();
        ns_flipped.not_before_ns += 1;
        ns_flipped.expires_ns += 1;
        assert_ne!(
            grant.canonical_signing_bytes()?,
            ns_flipped.canonical_signing_bytes()?
        );

        let other_pk = SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(signed.verify(&other_pk, now).is_err());

        let mut tampered = signed.clone();
        tampered.grant.revocation_epoch = 1;
        assert!(tampered.verify(&pk, now).is_err());

        signed.check_head_pin(&[0xAB; 20])?;
        assert!(signed.check_head_pin(&[0xCD; 20]).is_err());

        let mut drift_ok = signed;
        drift_ok.grant.allow_head_drift = true;
        assert_eq!(drift_ok.grant.effective_max_action_risk(), 0);
        drift_ok.check_head_pin(&[0xCD; 20])?;
        Ok(())
    }

    #[test]
    fn rejects_weak_zero_keys_ttl_caps_tier3_unsorted_and_secrets() -> Result<(), KernelError> {
        assert!(validate_grant_pubkey(&[0u8; 32]).is_err());
        let mut weak = [0u8; 32];
        weak[0] = 1;
        assert!(validate_grant_pubkey(&weak).is_err());

        let mut repo_too_long = sample_grant(ScheduledGrantDepClass::RepoScoped);
        repo_too_long.expires_ns = repo_too_long.not_before_ns + MAX_GRANT_TTL_REPO_SCOPED_NS + 1;
        assert!(repo_too_long.validate().is_err());

        let mut ext_too_long = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        ext_too_long.expires_ns = ext_too_long.not_before_ns + MAX_GRANT_TTL_EXTERNAL_ONLY_NS + 1;
        assert!(ext_too_long.validate().is_err());

        let mut neg_nb = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        neg_nb.not_before_ns = -1;
        neg_nb.expires_ns = 100;
        assert!(neg_nb.validate().is_err());

        let mut unsorted_ep = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        unsorted_ep.allowed_endpoint_ids = vec![[0x02; 16], [0x01; 16]];
        assert!(unsorted_ep.validate().is_err());

        let mut dup_ep = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        dup_ep.allowed_endpoint_ids = vec![[0x01; 16], [0x01; 16]];
        assert!(dup_ep.validate().is_err());

        let mut unsorted_models = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        unsorted_models.model_allowlist = vec!["z-model".to_owned(), "a-model".to_owned()];
        assert!(unsorted_models.validate().is_err());

        let mut bad_risk = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        bad_risk.max_action_risk = 5;
        assert!(bad_risk.validate().is_err());

        let mut tier3 = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        tier3.sandbox_tier = SandboxTier::Tier3WorktreeOnly;
        assert!(tier3.validate().is_err());

        let mut tier1 = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        tier1.sandbox_tier = SandboxTier::Tier1MicroVm;
        tier1.validate()?;

        let mut secret_id = sample_grant(ScheduledGrantDepClass::ExternalOnly);
        secret_id.issuer_key_id = "sk-proj-1234567890abcdefghijklmnop".to_owned();
        assert!(secret_id.validate().is_err());
        Ok(())
    }
}
