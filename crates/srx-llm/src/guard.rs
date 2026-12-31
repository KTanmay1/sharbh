//! Airgap gate, grammar validator, and VRAM residency guard (`V-LLM-05, 07, 08, 12`).

use crate::{GrammarConstraint, LlmError, LlmTransport, ModelIntent};
use serde_json::Value;
use srx_proto::EgressTier;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default wait time in milliseconds for cooperative VRAM unload (`2 s`).
pub const DEFAULT_SOFT_UNLOAD_MS: u64 = 2_000;
/// Default TTL in nanoseconds for local-weight broker leases (`5 min`).
pub const DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS: i64 = 300_000_000_000;
const MAX_LOCAL_WEIGHT_LEASE_TTL_NS: i64 = 24 * 60 * 60 * 1_000_000_000;
const MAX_MODEL_LABEL_BYTES: usize = 1_024;
/// Hysteresis window in milliseconds for Two-Tier Residency (`V-LLM-12`).
pub const TWO_TIER_HYSTERESIS_MS: u64 = 30_000;
/// Default unified-memory host threshold for `16 GiB` residency checks.
pub const UNIFIED_16GB_MB: u32 = 16_384;
/// Active-build spike reserve subtracted from live `available_mib` (`2.5 GiB`).
pub const SPIKE_RESERVE_MIB: u32 = 2_560;

/// Blocks remote provider routes under [`EgressTier::AirgapLocal`] (`V-LLM-08`).
#[derive(Clone, Copy, Debug)]
pub struct AirgapLlmGate {
    egress_tier: EgressTier,
}

impl AirgapLlmGate {
    /// Creates an egress gate bound to `egress_tier`.
    pub fn new(egress_tier: EgressTier) -> Self {
        Self { egress_tier }
    }

    /// Rejects non-supervised calls under `AirgapLocal` and `LocalPrivate` unless
    /// `PersonalMeshSupervised` is explicitly opted in via `MeshPrivateScope::PersonalFleet`.
    pub fn check_remote_allowed(
        &self,
        intent: ModelIntent,
        class: Option<crate::RuntimeClass>,
        scope: srx_proto::MeshPrivateScope,
    ) -> Result<(), LlmError> {
        let is_local_supervised = class == Some(crate::RuntimeClass::SupervisedAirgap);
        let is_personal_mesh_ok = self.egress_tier != EgressTier::AirgapLocal
            && scope == srx_proto::MeshPrivateScope::PersonalFleet
            && class == Some(crate::RuntimeClass::PersonalMeshSupervised);
        if self.egress_tier == EgressTier::AirgapLocal && !is_local_supervised {
            return Err(LlmError::AirgapBlocked);
        }
        if intent == ModelIntent::LocalPrivate && !(is_local_supervised || is_personal_mesh_ok) {
            return Err(LlmError::AirgapBlocked);
        }
        Ok(())
    }

    /// Routes `intent` to [`ModelIntent::LocalPrivate`] under `AirgapLocal`.
    pub fn route_intent(&self, intent: ModelIntent) -> ModelIntent {
        if self.egress_tier == EgressTier::AirgapLocal {
            ModelIntent::LocalPrivate
        } else {
            intent
        }
    }
}

const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_GRAMMAR_PAYLOAD_BYTES: usize = 256 * 1024;

fn check_json_depth(value: &Value, depth: usize) -> Result<(), LlmError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(LlmError::GrammarRejected);
    }
    match value {
        Value::Array(items) => {
            for item in items {
                check_json_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                check_json_depth(val, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validates model outputs against a [`GrammarConstraint`] (`V-LLM-07`).
#[derive(Clone, Copy, Debug, Default)]
pub struct GrammarValidator;

impl GrammarValidator {
    /// Validates `payload` against `constraint` and returns `GrammarRejected` on mismatch.
    pub fn validate(constraint: &GrammarConstraint, payload: &str) -> Result<(), LlmError> {
        match constraint {
            GrammarConstraint::None => Ok(()),
            GrammarConstraint::JsonObject => {
                if payload.len() > MAX_GRAMMAR_PAYLOAD_BYTES {
                    return Err(LlmError::GrammarRejected);
                }
                let parsed: Value =
                    serde_json::from_str(payload).map_err(|_| LlmError::GrammarRejected)?;
                check_json_depth(&parsed, 0)?;
                if parsed.is_object() {
                    Ok(())
                } else {
                    Err(LlmError::GrammarRejected)
                }
            }
            GrammarConstraint::JsonSchema(schema_str) => {
                if schema_str.len() > srx_proto::MAX_GRAMMAR_BYTES
                    || payload.len() > MAX_GRAMMAR_PAYLOAD_BYTES
                {
                    return Err(LlmError::GrammarRejected);
                }
                let schema: Value =
                    serde_json::from_str(schema_str).map_err(|_| LlmError::GrammarRejected)?;
                check_json_depth(&schema, 0)?;
                let parsed: Value =
                    serde_json::from_str(payload).map_err(|_| LlmError::GrammarRejected)?;
                check_json_depth(&parsed, 0)?;
                validate_json_schema(&schema, &parsed, 0)
            }
            GrammarConstraint::Ebnf(_) => {
                // Fail closed until this crate links an EBNF decoder.
                Err(LlmError::GrammarRejected)
            }
        }
    }
}

fn validate_json_schema(schema: &Value, value: &Value, depth: usize) -> Result<(), LlmError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(LlmError::GrammarRejected);
    }
    let Some(schema_obj) = schema.as_object() else {
        return Err(LlmError::GrammarRejected);
    };
    const SUPPORTED_KEYWORDS: &[&str] = &[
        "type",
        "enum",
        "required",
        "properties",
        "additionalProperties",
        "items",
        "$schema",
        "title",
        "description",
    ];
    if schema_obj
        .keys()
        .any(|k| !SUPPORTED_KEYWORDS.contains(&k.as_str()))
    {
        return Err(LlmError::GrammarRejected);
    }
    if let Some(type_val) = schema_obj.get("type") {
        let Some(expected_type) = type_val.as_str() else {
            return Err(LlmError::GrammarRejected);
        };
        let type_ok = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "number" => value.is_number(),
            // JSON Schema defines integer as any number with a zero fractional part.
            "integer" => {
                value.is_i64()
                    || value.is_u64()
                    || value
                        .as_f64()
                        .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            }
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        };
        if !type_ok {
            return Err(LlmError::GrammarRejected);
        }
    }
    if let Some(enum_val) = schema_obj.get("enum") {
        let Some(allowed) = enum_val.as_array() else {
            return Err(LlmError::GrammarRejected);
        };
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(LlmError::GrammarRejected);
        }
    }
    if let Some(required_val) = schema_obj.get("required") {
        let Some(required) = required_val.as_array() else {
            return Err(LlmError::GrammarRejected);
        };
        let Some(obj) = value.as_object() else {
            return Err(LlmError::GrammarRejected);
        };
        for req_key in required {
            let Some(key) = req_key.as_str() else {
                return Err(LlmError::GrammarRejected);
            };
            if !obj.contains_key(key) {
                return Err(LlmError::GrammarRejected);
            }
        }
    }
    if let Some(props_val) = schema_obj.get("properties") {
        let Some(props) = props_val.as_object() else {
            return Err(LlmError::GrammarRejected);
        };
        let Some(obj) = value.as_object() else {
            return Err(LlmError::GrammarRejected);
        };
        for (prop_key, prop_schema) in props {
            if let Some(field_val) = obj.get(prop_key) {
                validate_json_schema(prop_schema, field_val, depth + 1)?;
            }
        }
    }
    if let Some(additional) = schema_obj.get("additionalProperties") {
        match additional {
            Value::Bool(true) => {}
            Value::Bool(false) => {
                let Some(obj) = value.as_object() else {
                    return Err(LlmError::GrammarRejected);
                };
                let props = match schema_obj.get("properties") {
                    Some(p) => Some(p.as_object().ok_or(LlmError::GrammarRejected)?),
                    None => None,
                };
                for key in obj.keys() {
                    let allowed = props.is_some_and(|p| p.contains_key(key));
                    if !allowed {
                        return Err(LlmError::GrammarRejected);
                    }
                }
            }
            _ => return Err(LlmError::GrammarRejected),
        }
    }
    if let Some(items_schema) = schema_obj.get("items") {
        let Some(arr) = value.as_array() else {
            return Err(LlmError::GrammarRejected);
        };
        for item in arr {
            validate_json_schema(items_schema, item, depth + 1)?;
        }
    }
    Ok(())
}

/// Model residency request checked against unified-memory limits (`V-LLM-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelResidencyRequest {
    pub model_label: String,
    pub weights_mb: u32,
    pub kv_cache_q8_mb: u32,
    pub kv_quant: String,
}

fn bytes_to_mib_ceil(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(1_048_576)).unwrap_or(u32::MAX)
}

fn wall_clock_now_ns(fallback_ns: i64) -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(fallback_ns)
}

fn validate_model_label(label: &str) -> Result<(), LlmError> {
    if label.is_empty()
        || label.len() > MAX_MODEL_LABEL_BYTES
        || label.chars().any(srx_proto::is_invisible_or_control)
    {
        return Err(LlmError::TransportFailed {
            detail:
                "invalid model label: must be 1..=1024 bytes without control or invisible chars"
                    .to_owned(),
        });
    }
    Ok(())
}

fn sanitize_kv_quant(raw: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= MAX_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() || srx_proto::is_invisible_or_control(ch) {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Opaque 16-byte lease holder identifier decoupled from `srx-kernel`.
pub type WeightHolderId = [u8; 16];

/// Request for an exclusive or budgeted local model-weight lease slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightLeaseRequest {
    pub holder_id: WeightHolderId,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub ttl_ns: i64,
    pub enqueued_ns: i64,
    pub pid: Option<u32>,
    pub single_gpu_cap: bool,
}

/// Active lease grant returned by a [`WeightLeaseBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightLeaseGrant {
    pub grant_id: [u8; 16],
    pub holder_id: WeightHolderId,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub granted_ns: i64,
    pub expires_ns: i64,
    pub pid: Option<u32>,
}

/// Broker boundary for local model-weight slot leases without coupling `srx-llm` to `srx-kernel`.
pub trait WeightLeaseBroker: Send + Sync {
    /// Reserves a slot for `req` at `now_ns`, returning `Ok(None)` when denied by capacity.
    fn request_slot(
        &self,
        req: &WeightLeaseRequest,
        now_ns: i64,
    ) -> Result<Option<WeightLeaseGrant>, LlmError>;

    /// Releases the previously issued `grant_id` at `now_ns`.
    fn release_slot(&self, grant_id: [u8; 16], now_ns: i64) -> Result<(), LlmError>;
}

/// Exclusive RAII lease backed by [`WeightLeaseBroker`] for local model weights (`Q7`).
///
/// Acquires a single-GPU-capped slot before weight loading and releases it on [`Self::release`]
/// or [`Drop`].
pub struct ResourceLease<B: WeightLeaseBroker + ?Sized = dyn WeightLeaseBroker> {
    broker: Arc<B>,
    grant: WeightLeaseGrant,
    model_label: String,
    released: bool,
}

impl<B: WeightLeaseBroker + ?Sized> fmt::Debug for ResourceLease<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceLease")
            .field("grant_id", &self.grant.grant_id)
            .field("model_label", &self.model_label)
            .field("reserved_bytes", &self.reserved_bytes())
            .field("released", &self.released)
            .finish()
    }
}

impl<B: WeightLeaseBroker + ?Sized> ResourceLease<B> {
    /// Requests an exclusive `single_gpu_cap` slot for `required_bytes` of local weights.
    pub fn acquire_local_weights(
        broker: Arc<B>,
        holder_id: WeightHolderId,
        model_label: impl Into<String>,
        required_bytes: u64,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<Self, LlmError> {
        let model_label = model_label.into();
        validate_model_label(&model_label)?;
        if now_ns < 0
            || ttl_ns <= 0
            || ttl_ns > MAX_LOCAL_WEIGHT_LEASE_TTL_NS
            || now_ns.checked_add(ttl_ns).is_none()
        {
            return Err(LlmError::TransportFailed {
                detail: "invalid lease timestamp or TTL bounds".to_owned(),
            });
        }
        if required_bytes == 0 {
            return Err(LlmError::InsufficientMemory {
                required_mb: 0,
                budget_mb: 0,
            });
        }
        let req = WeightLeaseRequest {
            holder_id,
            cpu_rss_bytes: 0,
            gpu_vram_bytes: required_bytes,
            ttl_ns,
            enqueued_ns: now_ns,
            pid: Some(std::process::id()),
            single_gpu_cap: true,
        };
        match broker.request_slot(&req, now_ns)? {
            Some(grant) => Ok(Self {
                broker,
                grant,
                model_label,
                released: false,
            }),
            None => Err(LlmError::InsufficientMemory {
                required_mb: bytes_to_mib_ceil(required_bytes),
                budget_mb: 0,
            }),
        }
    }

    /// Returns the underlying broker grant metadata.
    pub fn grant(&self) -> &WeightLeaseGrant {
        &self.grant
    }

    /// Returns the raw 16-byte grant identifier for IPC wire payloads.
    pub fn grant_id_bytes(&self) -> [u8; 16] {
        self.grant.grant_id
    }

    /// Returns the model label bound to this lease.
    pub fn model_label(&self) -> &str {
        &self.model_label
    }

    /// Returns the total CPU and GPU bytes reserved by this lease.
    pub fn reserved_bytes(&self) -> u64 {
        self.grant
            .cpu_rss_bytes
            .saturating_add(self.grant.gpu_vram_bytes)
    }

    /// Explicitly releases the broker slot and surfaces any broker error.
    pub fn release(mut self, now_ns: i64) -> Result<(), LlmError> {
        if now_ns < 0 {
            return Err(LlmError::TransportFailed {
                detail: "invalid release timestamp: must be non-negative".to_owned(),
            });
        }
        self.released = true;
        self.broker.release_slot(self.grant.grant_id, now_ns)
    }
}

impl<B: WeightLeaseBroker + ?Sized> Drop for ResourceLease<B> {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            let _ = self.broker.release_slot(
                self.grant.grant_id,
                wall_clock_now_ns(self.grant.granted_ns),
            );
        }
    }
}

/// Enforces cooperative `soft_unload` timeouts and `16 GiB` residency caps (`V-LLM-05`, `V-LLM-12`).
#[derive(Clone, Debug)]
pub struct VramLeaseGuard {
    pub host_memory_mb: u32,
    pub soft_unload_timeout_ms: u64,
    pub hysteresis_ms: u64,
    last_transition_ns: Option<i64>,
    force_killed: bool,
}

impl Default for VramLeaseGuard {
    fn default() -> Self {
        Self::new(UNIFIED_16GB_MB)
    }
}

impl VramLeaseGuard {
    /// Creates a guard with a `2 s` unload timeout and `30 s` hysteresis.
    pub fn new(host_memory_mb: u32) -> Self {
        Self {
            host_memory_mb,
            soft_unload_timeout_ms: DEFAULT_SOFT_UNLOAD_MS,
            hysteresis_ms: TWO_TIER_HYSTERESIS_MS,
            last_transition_ns: None,
            force_killed: false,
        }
    }

    /// Checks if `req` fits in `available_mib - SPIKE_RESERVE_MIB` with `Q8_0`/`Q4_0` KV quant.
    pub fn admit_model(
        &mut self,
        req: &ModelResidencyRequest,
        available_mib: u32,
        now_ns: i64,
    ) -> Result<(), LlmError> {
        if now_ns < 0 {
            return Err(LlmError::TransportFailed {
                detail: "invalid admission timestamp: must be non-negative".to_owned(),
            });
        }
        validate_model_label(&req.model_label)?;
        let effective_avail = available_mib.min(self.host_memory_mb);
        let usable_mb = effective_avail.saturating_sub(SPIKE_RESERVE_MIB);
        if req.weights_mb == 0 {
            return Err(LlmError::InsufficientMemory {
                required_mb: 0,
                budget_mb: usable_mb,
            });
        }
        let Some(required_mb) = req.weights_mb.checked_add(req.kv_cache_q8_mb) else {
            return Err(LlmError::InsufficientMemory {
                required_mb: u32::MAX,
                budget_mb: usable_mb,
            });
        };
        if required_mb > usable_mb {
            return Err(LlmError::InsufficientMemory {
                required_mb,
                budget_mb: usable_mb,
            });
        }
        if !req.kv_quant.eq_ignore_ascii_case("Q8_0") && !req.kv_quant.eq_ignore_ascii_case("Q4_0")
        {
            return Err(LlmError::UnsupportedKvQuant {
                quant: sanitize_kv_quant(&req.kv_quant),
            });
        }
        let hyst_ns = i64::try_from(self.hysteresis_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        if let Some(prev) = self.last_transition_ns {
            let elapsed_ns = now_ns.saturating_sub(prev).max(0);
            if elapsed_ns < hyst_ns {
                let remaining_ns = hyst_ns.saturating_sub(elapsed_ns).max(0) as u64;
                let retry_after_ms = remaining_ns.div_ceil(1_000_000);
                return Err(LlmError::ResidencyHysteresisActive { retry_after_ms });
            }
        }
        self.last_transition_ns = Some(now_ns);
        Ok(())
    }

    /// Checks `req` against memory limits and acquires an exclusive [`ResourceLease`] slot.
    ///
    /// Restores the prior hysteresis timestamp if the broker denies the slot.
    pub fn admit_and_lease<B: WeightLeaseBroker + ?Sized>(
        &mut self,
        broker: Arc<B>,
        holder_id: WeightHolderId,
        req: &ModelResidencyRequest,
        available_mib: u32,
        now_ns: i64,
    ) -> Result<ResourceLease<B>, LlmError> {
        let prev_transition = self.last_transition_ns;
        self.admit_model(req, available_mib, now_ns)?;
        let required_mib = req.weights_mb.saturating_add(req.kv_cache_q8_mb);
        let required_bytes = u64::from(required_mib).saturating_mul(1_048_576);
        match ResourceLease::acquire_local_weights(
            broker,
            holder_id,
            req.model_label.clone(),
            required_bytes,
            DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
            now_ns,
        ) {
            Ok(lease) => Ok(lease),
            Err(err) => {
                self.last_transition_ns = prev_transition;
                let budget_mb = available_mib
                    .min(self.host_memory_mb)
                    .saturating_sub(SPIKE_RESERVE_MIB);
                Err(match err {
                    LlmError::InsufficientMemory { required_mb, .. } => {
                        LlmError::InsufficientMemory {
                            required_mb,
                            budget_mb,
                        }
                    }
                    other => other,
                })
            }
        }
    }

    /// Waits for `soft_unload` acknowledgment before it records a forced stop.
    pub async fn revoke_lease<T: LlmTransport>(&mut self, transport: &T) -> Result<(), LlmError> {
        let timeout_ms = self.soft_unload_timeout_ms;
        let result = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            transport.soft_unload(timeout_ms),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                self.force_killed = false;
                Ok(())
            }
            Ok(Err(e)) => {
                self.force_killed = true;
                Err(e)
            }
            Err(_) => {
                self.force_killed = true;
                Err(LlmError::UnloadTimeout { timeout_ms })
            }
        }
    }

    /// Returns `true` when the last lease revocation used a forced stop.
    pub fn was_force_killed(&self) -> bool {
        self.force_killed
    }
}

#[cfg(test)]
mod guard_hardening_tests {
    use super::*;

    #[test]
    fn grammar_validator_bounds_schema_size_and_payload_nesting_depth() {
        let oversized_schema = format!(
            "{{\"title\":\"{}\"}}",
            "a".repeat(srx_proto::MAX_GRAMMAR_BYTES)
        );
        assert!(matches!(
            GrammarValidator::validate(&GrammarConstraint::JsonSchema(oversized_schema), "{}"),
            Err(LlmError::GrammarRejected)
        ));

        let mut deep = String::new();
        for _ in 0..20 {
            deep.push_str("{\"a\":");
        }
        deep.push('1');
        for _ in 0..20 {
            deep.push('}');
        }
        assert!(matches!(
            GrammarValidator::validate(&GrammarConstraint::JsonObject, &deep),
            Err(LlmError::GrammarRejected)
        ));
    }

    #[test]
    fn vram_lease_guard_enforces_host_memory_cap_nonzero_weights_and_overflow() {
        let mut guard = VramLeaseGuard::new(UNIFIED_16GB_MB);
        let huge = ModelResidencyRequest {
            model_label: "huge".to_owned(),
            weights_mb: 15_000,
            kv_cache_q8_mb: 500,
            kv_quant: "Q8_0".to_owned(),
        };
        // Even if probe reports > host_memory_mb, host_memory_mb cap must hold.
        assert!(matches!(
            guard.admit_model(&huge, 65_536, 100),
            Err(LlmError::InsufficientMemory { .. })
        ));

        let zero_w = ModelResidencyRequest {
            model_label: "zero".to_owned(),
            weights_mb: 0,
            kv_cache_q8_mb: 512,
            kv_quant: "Q8_0".to_owned(),
        };
        assert!(matches!(
            guard.admit_model(&zero_w, 12_000, 100),
            Err(LlmError::InsufficientMemory { .. })
        ));

        let overflow = ModelResidencyRequest {
            model_label: "ovf".to_owned(),
            weights_mb: u32::MAX,
            kv_cache_q8_mb: 1,
            kv_quant: "Q8_0".to_owned(),
        };
        assert!(matches!(
            guard.admit_model(&overflow, 12_000, 100),
            Err(LlmError::InsufficientMemory { .. })
        ));
    }
}
