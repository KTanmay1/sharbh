//! Fail-closed tests for `srx_sandbox::twin` (`RFC-C2`, `design/twin.md`).

use srx_proto::{EgressTier, MAX_TWIN_MEMORY_MIB, TwinBackendKind};
use srx_sandbox::{
    MandrhRpcSandboxConfig, RuntimeTwinProvider, Tier1RuntimeTwinProvider, TwinInfraError,
    TwinProviderHandle, TwinSpawnRequest, format_runtime_twin_lease_path,
    validate_twin_spawn_request, verify_fork_reseed_barrier,
};
use std::path::PathBuf;

fn sample_req(egress_tier: EgressTier, memory_mib: u32) -> TwinSpawnRequest {
    TwinSpawnRequest {
        twin_id: [1u8; 16],
        repro_id: [2u8; 16],
        parent_vm_gen_id: [3u8; 16],
        skeleton_blake3: [4u8; 32],
        backend: TwinBackendKind::Auto,
        memory_mib,
        egress_tier,
        repo_id: "sharbh".to_owned(),
        base_oid: "abc123".to_owned(),
    }
}

#[test]
fn twin_spawn_enforces_airgap_and_memory_ceiling() {
    assert_eq!(
        validate_twin_spawn_request(&sample_req(EgressTier::InternetRelay, 512)),
        Err(TwinInfraError::AirgapRequired)
    );
    assert_eq!(
        validate_twin_spawn_request(&sample_req(
            EgressTier::AirgapLocal,
            MAX_TWIN_MEMORY_MIB + 1
        )),
        Err(TwinInfraError::MemoryLimitExceeded {
            actual: MAX_TWIN_MEMORY_MIB + 1,
            limit: MAX_TWIN_MEMORY_MIB,
        })
    );
    assert!(validate_twin_spawn_request(&sample_req(EgressTier::AirgapLocal, 512)).is_ok());
}

#[test]
fn unconfigured_provider_never_downgrades_silently() {
    let provider = Tier1RuntimeTwinProvider::unconfigured();
    assert_eq!(
        provider.probe_twin_backend(TwinBackendKind::Auto),
        Err(TwinInfraError::DowngradeForbidden)
    );
    assert_eq!(
        provider.spawn_twin(&sample_req(EgressTier::AirgapLocal, 512)),
        Err(TwinInfraError::DowngradeForbidden)
    );
    let mandrh_unverified =
        Tier1RuntimeTwinProvider::unconfigured().with_mandrh(MandrhRpcSandboxConfig {
            socket_path: PathBuf::from("/nonexistent/mandrh.sock"),
            prng_reseed_verified: false,
        });
    assert_eq!(
        mandrh_unverified.probe_twin_backend(TwinBackendKind::Mandrh),
        Err(TwinInfraError::PrngReseedUnverified)
    );
}

#[test]
fn fork_reseed_barrier_requires_prng_reseed_and_rotated_vm_gen_id() {
    let parent = [3u8; 16];
    let mut handle = TwinProviderHandle {
        twin_id: [1u8; 16],
        backend: TwinBackendKind::Mandrh,
        vm_gen_id: parent,
        prng_reseeded: true,
        memory_mib: 512,
        pid: 42,
        worktree_path: format_runtime_twin_lease_path([1u8; 16]),
    };
    assert!(handle.worktree_path.starts_with("/runtime-twin/"));
    assert_eq!(
        verify_fork_reseed_barrier(parent, &handle),
        Err(TwinInfraError::VmGenIdUnchanged)
    );

    handle.vm_gen_id = [9u8; 16];
    handle.prng_reseeded = false;
    assert_eq!(
        verify_fork_reseed_barrier(parent, &handle),
        Err(TwinInfraError::PrngReseedUnverified)
    );

    handle.prng_reseeded = true;
    assert!(verify_fork_reseed_barrier(parent, &handle).is_ok());

    handle.backend = TwinBackendKind::Auto;
    assert_eq!(
        verify_fork_reseed_barrier(parent, &handle),
        Err(TwinInfraError::DowngradeForbidden)
    );
}

#[test]
fn twin_hardening_validates_repo_oid_worktree_path_and_auto_prng_error() {
    for bad_repo in [" sharbh", "../escape", "a\\b", "bad\u{202E}repo"] {
        let mut req = sample_req(EgressTier::AirgapLocal, 512);
        req.repo_id = bad_repo.to_owned();
        assert!(validate_twin_spawn_request(&req).is_err());
    }
    let long_oid = "a".repeat(65);
    for bad_oid in [
        "--upload-pack",
        "abc..def",
        " abc123",
        "xyz123",
        long_oid.as_str(),
    ] {
        let mut req = sample_req(EgressTier::AirgapLocal, 512);
        req.base_oid = bad_oid.to_owned();
        assert!(validate_twin_spawn_request(&req).is_err());
    }

    let mandrh_unverified =
        Tier1RuntimeTwinProvider::unconfigured().with_mandrh(MandrhRpcSandboxConfig {
            socket_path: PathBuf::from("/nonexistent/mandrh.sock"),
            prng_reseed_verified: false,
        });
    assert_eq!(
        mandrh_unverified.probe_twin_backend(TwinBackendKind::Auto),
        Err(TwinInfraError::PrngReseedUnverified)
    );

    let parent = [3u8; 16];
    let good = TwinProviderHandle {
        twin_id: [1u8; 16],
        backend: TwinBackendKind::Mandrh,
        vm_gen_id: [9u8; 16],
        prng_reseeded: true,
        memory_mib: 512,
        pid: 42,
        worktree_path: format_runtime_twin_lease_path([1u8; 16]),
    };
    let mut bad_twin_id = good.clone();
    bad_twin_id.twin_id = [0u8; 16];
    assert!(verify_fork_reseed_barrier(parent, &bad_twin_id).is_err());

    let mut bad_mem = good.clone();
    bad_mem.memory_mib = 0;
    assert!(verify_fork_reseed_barrier(parent, &bad_mem).is_err());
    bad_mem.memory_mib = MAX_TWIN_MEMORY_MIB + 1;
    assert!(verify_fork_reseed_barrier(parent, &bad_mem).is_err());

    let mut spoofed_path = good.clone();
    spoofed_path.worktree_path = "/etc/passwd".to_owned();
    assert!(verify_fork_reseed_barrier(parent, &spoofed_path).is_err());
    spoofed_path.worktree_path = format_runtime_twin_lease_path([2u8; 16]);
    assert!(verify_fork_reseed_barrier(parent, &spoofed_path).is_err());
}
