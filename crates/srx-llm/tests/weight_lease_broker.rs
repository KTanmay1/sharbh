#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests verifying exclusive `WeightLeaseBroker` slots for local weights (`Q7`, `#1561`).

use srx_llm::{
    DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS, LlmError, ModelResidencyRequest, ResourceLease,
    UNIFIED_16GB_MB, VramLeaseGuard, WeightHolderId, WeightLeaseBroker, WeightLeaseGrant,
    WeightLeaseRequest,
};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

const SIXTEEN_GIB: u64 = 16 * 1024 * 1024 * 1024;
const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
const BASE_NOW_NS: i64 = 1_700_000_000_000_000_000;

#[derive(Default)]
struct BrokerState {
    next_id: u128,
    grants: Vec<(WeightLeaseGrant, bool)>,
}

struct InMemoryWeightLeaseBroker {
    host_budget_bytes: u64,
    state: Mutex<BrokerState>,
}

impl InMemoryWeightLeaseBroker {
    fn new(host_budget_bytes: u64) -> Self {
        Self {
            host_budget_bytes,
            state: Mutex::new(BrokerState::default()),
        }
    }

    fn active_grant_count(&self, now_ns: i64) -> usize {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|_| panic!("broker mutex poisoned"));
        state.grants.retain(|(grant, _)| grant.expires_ns > now_ns);
        state.grants.len()
    }
}

impl WeightLeaseBroker for InMemoryWeightLeaseBroker {
    fn request_slot(
        &self,
        req: &WeightLeaseRequest,
        now_ns: i64,
    ) -> Result<Option<WeightLeaseGrant>, LlmError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|_| panic!("broker mutex poisoned"));
        state.grants.retain(|(grant, _)| grant.expires_ns > now_ns);
        if req.single_gpu_cap && state.grants.iter().any(|(_, exclusive)| *exclusive) {
            return Ok(None);
        }
        let used_bytes = state.grants.iter().fold(0u64, |acc, (grant, _)| {
            acc.saturating_add(grant.cpu_rss_bytes)
                .saturating_add(grant.gpu_vram_bytes)
        });
        let needed_bytes = req.cpu_rss_bytes.saturating_add(req.gpu_vram_bytes);
        if used_bytes.saturating_add(needed_bytes) > self.host_budget_bytes {
            return Ok(None);
        }
        state.next_id = state.next_id.saturating_add(1);
        let grant = WeightLeaseGrant {
            grant_id: state.next_id.to_be_bytes(),
            holder_id: req.holder_id,
            cpu_rss_bytes: req.cpu_rss_bytes,
            gpu_vram_bytes: req.gpu_vram_bytes,
            granted_ns: now_ns,
            expires_ns: now_ns.saturating_add(req.ttl_ns),
            pid: req.pid,
        };
        state.grants.push((grant.clone(), req.single_gpu_cap));
        Ok(Some(grant))
    }

    fn release_slot(&self, grant_id: [u8; 16], now_ns: i64) -> Result<(), LlmError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|_| panic!("broker mutex poisoned"));
        state.grants.retain(|(grant, _)| grant.expires_ns > now_ns);
        state.grants.retain(|(grant, _)| grant.grant_id != grant_id);
        Ok(())
    }
}

fn broker_16gb() -> Arc<InMemoryWeightLeaseBroker> {
    Arc::new(InMemoryWeightLeaseBroker::new(SIXTEEN_GIB))
}

fn worker_id(tag: u8) -> WeightHolderId {
    let mut id = [0u8; 16];
    id[6] = 0x70;
    id[8] = 0x80;
    id[15] = tag;
    id
}

#[test]
fn two_16gb_models_cannot_load_at_once_on_16gb_host() {
    let broker = broker_16gb();
    let holder_a = worker_id(0xA1);
    let holder_b = worker_id(0xB2);
    let holder_c = worker_id(0xC3);

    let lease_a = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        holder_a,
        "model-a-16gb",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS,
    )
    .unwrap_or_else(|e| panic!("model A lease should succeed: {e}"));
    assert_eq!(lease_a.model_label(), "model-a-16gb");
    assert_eq!(lease_a.reserved_bytes(), SIXTEEN_GIB);

    let err_b = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        holder_b,
        "model-b-16gb",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS,
    );
    assert!(
        matches!(err_b, Err(LlmError::InsufficientMemory { .. })),
        "second 16 GiB model must be denied, got {err_b:?}"
    );

    let err_c = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        holder_c,
        "model-c-4gb",
        FOUR_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS,
    );
    assert!(
        matches!(err_c, Err(LlmError::InsufficientMemory { .. })),
        "smaller model must also be denied while exclusive slot is active, got {err_c:?}"
    );

    lease_a
        .release(BASE_NOW_NS + 1_000)
        .unwrap_or_else(|e| panic!("release model A: {e}"));

    let lease_b = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        holder_b,
        "model-b-16gb",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS + 2_000,
    )
    .unwrap_or_else(|e| panic!("model B should acquire after A unloads: {e}"));
    assert_eq!(lease_b.reserved_bytes(), SIXTEEN_GIB);
    lease_b
        .release(BASE_NOW_NS + 3_000)
        .unwrap_or_else(|e| panic!("release model B: {e}"));
    assert_eq!(broker.active_grant_count(BASE_NOW_NS + 4_000), 0);
}

#[test]
fn drop_releases_weight_lease_for_next_model() {
    let broker = broker_16gb();
    {
        let _lease_a = ResourceLease::acquire_local_weights(
            Arc::clone(&broker),
            worker_id(0xD1),
            "model-a-drop",
            SIXTEEN_GIB,
            DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
            BASE_NOW_NS,
        )
        .unwrap_or_else(|e| panic!("model A lease should succeed: {e}"));
    }

    let lease_b = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        worker_id(0xD2),
        "model-b-after-drop",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS + 1_000,
    )
    .unwrap_or_else(|e| panic!("model B should acquire after A drops: {e}"));
    lease_b
        .release(BASE_NOW_NS + 2_000)
        .unwrap_or_else(|e| panic!("release model B: {e}"));
}

#[test]
fn concurrent_16gb_model_loads_allow_strictly_one_winner() {
    let broker = broker_16gb();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::with_capacity(2);

    for idx in 0..2 {
        let b = Arc::clone(&broker);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            ResourceLease::acquire_local_weights(
                b,
                worker_id(0xE0 + idx),
                format!("concurrent-{idx}"),
                SIXTEEN_GIB,
                DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
                BASE_NOW_NS,
            )
        }));
    }

    let mut winners = Vec::new();
    let mut denied = 0usize;
    for handle in handles {
        match handle.join().unwrap_or_else(|_| panic!("worker panicked")) {
            Ok(lease) => winners.push(lease),
            Err(LlmError::InsufficientMemory { .. }) => denied += 1,
            Err(other) => panic!("unexpected lease error: {other}"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one 16 GiB model may win");
    assert_eq!(denied, 1, "exactly one 16 GiB model must be denied");

    drop(winners);

    let follow_up = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        worker_id(0xE9),
        "post-race-16gb",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS + 1_000,
    )
    .unwrap_or_else(|e| panic!("follow-up acquire should succeed after winner drops: {e}"));
    follow_up
        .release(BASE_NOW_NS + 2_000)
        .unwrap_or_else(|e| panic!("release follow-up: {e}"));
}

#[test]
fn vram_lease_guard_admit_and_lease_enforces_exclusivity_without_poisoning_hysteresis() {
    let broker = broker_16gb();
    let mut guard_a = VramLeaseGuard::new(UNIFIED_16GB_MB);
    let mut guard_b = VramLeaseGuard::new(UNIFIED_16GB_MB);

    let req_a = ModelResidencyRequest {
        model_label: "model-a-q8".to_owned(),
        weights_mb: 8_000,
        kv_cache_q8_mb: 1_024,
        kv_quant: "Q8_0".to_owned(),
    };
    let req_b = ModelResidencyRequest {
        model_label: "model-b-q8".to_owned(),
        weights_mb: 8_000,
        kv_cache_q8_mb: 1_024,
        kv_quant: "Q8_0".to_owned(),
    };

    let lease_a = guard_a
        .admit_and_lease(
            Arc::clone(&broker),
            worker_id(0xF1),
            &req_a,
            UNIFIED_16GB_MB,
            BASE_NOW_NS,
        )
        .unwrap_or_else(|e| panic!("guard A should admit and lease: {e}"));

    let err_b = guard_b.admit_and_lease(
        Arc::clone(&broker),
        worker_id(0xF2),
        &req_b,
        UNIFIED_16GB_MB,
        BASE_NOW_NS,
    );
    assert!(
        matches!(
            err_b,
            Err(LlmError::InsufficientMemory {
                required_mb: 9_024,
                budget_mb: 13_824,
            })
        ),
        "guard B must be denied while guard A holds lease, got {err_b:?}"
    );

    drop(lease_a);

    // Retry at the exact same timestamp: broker denial must have rolled back hysteresis.
    let lease_b = guard_b
        .admit_and_lease(
            Arc::clone(&broker),
            worker_id(0xF2),
            &req_b,
            UNIFIED_16GB_MB,
            BASE_NOW_NS,
        )
        .unwrap_or_else(|e| panic!("guard B should acquire at same timestamp after drop: {e}"));
    lease_b
        .release(BASE_NOW_NS + 1_000)
        .unwrap_or_else(|e| panic!("release lease B: {e}"));
}

#[test]
fn lease_and_guard_reject_invalid_timestamps_ttl_labels_and_release_does_not_leak() {
    let broker = broker_16gb();
    let holder = worker_id(0xE1);

    // Reject negative now_ns, excessive TTL, i64 overflow, and empty/control/BiDi labels.
    assert!(
        ResourceLease::acquire_local_weights(
            Arc::clone(&broker),
            holder,
            "ok-model",
            FOUR_GIB,
            DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
            -1,
        )
        .is_err()
    );
    assert!(
        ResourceLease::acquire_local_weights(
            Arc::clone(&broker),
            holder,
            "ok-model",
            FOUR_GIB,
            25 * 60 * 60 * 1_000_000_000,
            BASE_NOW_NS,
        )
        .is_err()
    );
    assert!(
        ResourceLease::acquire_local_weights(
            Arc::clone(&broker),
            holder,
            "ok-model",
            FOUR_GIB,
            DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
            i64::MAX - 10,
        )
        .is_err()
    );
    for bad_label in ["", "bad\x1bmodel", "bad\u{202E}model"] {
        assert!(
            ResourceLease::acquire_local_weights(
                Arc::clone(&broker),
                holder,
                bad_label,
                FOUR_GIB,
                DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
                BASE_NOW_NS,
            )
            .is_err()
        );
    }

    // release(-1) must return Err AND still release the broker slot via Drop.
    let lease = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        holder,
        "leak-check",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS,
    )
    .unwrap_or_else(|e| panic!("acquire failed: {e}"));
    assert!(lease.release(-1).is_err());

    let reacquired = ResourceLease::acquire_local_weights(
        Arc::clone(&broker),
        worker_id(0xE2),
        "after-invalid-release",
        SIXTEEN_GIB,
        DEFAULT_LOCAL_WEIGHT_LEASE_TTL_NS,
        BASE_NOW_NS + 1_000,
    )
    .unwrap_or_else(|e| panic!("slot leaked after release(-1): {e}"));
    reacquired
        .release(BASE_NOW_NS + 2_000)
        .unwrap_or_else(|e| panic!("release reacquired failed: {e}"));

    let mut guard = VramLeaseGuard::new(UNIFIED_16GB_MB);
    let bad_quant_req = ModelResidencyRequest {
        model_label: "valid".to_owned(),
        weights_mb: 1_024,
        kv_cache_q8_mb: 256,
        kv_quant: format!("F16\x1b\u{202E}{}", "x".repeat(80)),
    };
    match guard.admit_model(&bad_quant_req, 12_000, BASE_NOW_NS) {
        Err(LlmError::UnsupportedKvQuant { quant }) => {
            assert!(!quant.contains('\x1b'));
            assert!(!quant.contains('\u{202E}'));
            assert!(quant.ends_with("..."));
        }
        other => panic!("expected sanitized UnsupportedKvQuant, got {other:?}"),
    }
    let ok_req = ModelResidencyRequest {
        model_label: "valid".to_owned(),
        weights_mb: 1_024,
        kv_cache_q8_mb: 256,
        kv_quant: "Q8_0".to_owned(),
    };
    assert!(guard.admit_model(&ok_req, 12_000, -5).is_err());
    let bad_label_req = ModelResidencyRequest {
        model_label: "bad\u{202E}".to_owned(),
        weights_mb: 1_024,
        kv_cache_q8_mb: 256,
        kv_quant: "Q8_0".to_owned(),
    };
    assert!(
        guard
            .admit_model(&bad_label_req, 12_000, BASE_NOW_NS)
            .is_err()
    );
}
