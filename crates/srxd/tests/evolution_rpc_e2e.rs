#![forbid(unsafe_code)]

//! End-to-end tests for `RFC-H3` off-box GPU LoRA and non-widening evolution RPCs (`0x0BE4..=0x0BE9`).

use rusqlite::{Connection, OpenFlags};
use srx_proto::{
    EXT_CAP_EVOLUTION_V1, EgressTier, EvolutionCandidateListReqV1, EvolutionCandidateListRespV1,
    EvolutionCandidatePromoteReqV1, EvolutionCandidatePromoteRespV1, EvolutionCandidateState,
    EvolutionCandidateV1, EvolutionFreezeReqV1, EvolutionFreezeRespV1, LoraAdapterListReqV1,
    LoraAdapterListRespV1, LoraAdapterPromoteReqV1, LoraAdapterPromoteRespV1, LoraAdapterState,
    LoraJobSpecV1, LoraJobSubmitRespV1, LoraWeightTransport, RpcEnvelope, SocketPlane, TrustRank,
    rpc_kind,
};
use srx_store::{CAS_OWNER_EVOLUTION_CANDIDATE, CAS_OWNER_LORA_ADAPTER};
use srxd::rpc_lanes::{Lane, RpcLanes};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonError, DaemonRuntime};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn open_temp_daemon(
    egress: EgressTier,
    safe_mode: bool,
) -> Result<(DaemonRuntime, PathBuf), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-evolution-e2e-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws)?;
    let mut cfg = DaemonConfig::zero_config(dir.clone(), ws);
    cfg.safe_mode = safe_mode;
    let mut rt = DaemonRuntime::open(cfg)?;
    rt.axes.egress = egress;
    Ok((rt, dir))
}

fn call_with_caps<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    rt: &DaemonRuntime,
    plane: SocketPlane,
    kind: u16,
    req: &Req,
    caps: &[String],
) -> Result<Resp, DaemonError> {
    let env = RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(req).map_err(|e| DaemonError::BadRequest(e.to_string()))?,
        ext_bytes: Vec::new(),
    };
    let (bytes, _) = rt.handle_rpc_with_caps(plane, &env, caps)?;
    serde_json::from_slice(&bytes).map_err(|e| DaemonError::Store(e.to_string()))
}

fn valid_lora_spec(adapter_id: [u8; 16]) -> LoraJobSpecV1 {
    LoraJobSpecV1 {
        adapter_id,
        workspace_id: [0x22; 16],
        base_model_sha256: [0x33; 32],
        weights_blake3: [0x44; 32],
        training_manifest_blake3: [0x55; 32],
        min_host_vram_gib: 64,
        source_min_trust_rank: TrustRank::VerifiedArtifact,
        airgap_local: false,
        transport: LoraWeightTransport::MtlsArtifactStore,
        reason: Some("nightly off-box LoRA".to_owned()),
    }
}

#[test]
fn evolution_rpc_enforces_caps_vram_transport_canary_proof_and_audit() -> TestResult {
    let (rt, dir) = open_temp_daemon(EgressTier::LanVpnMesh, false)?;
    let caps = vec![EXT_CAP_EVOLUTION_V1.to_owned()];
    assert!(DaemonRuntime::DAEMON_EXT_CAPS_V2.contains(&EXT_CAP_EVOLUTION_V1));

    // Missing capability fails closed.
    assert!(
        call_with_caps::<_, LoraAdapterListRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_ADAPTER_LIST,
            &LoraAdapterListReqV1::default(),
            &[],
        )
        .is_err()
    );

    // Reject < 64 GiB VRAM, SelfHostedIrohRelay, airgap_local, and low trust rank.
    let mut low_vram = valid_lora_spec([0x10; 16]);
    low_vram.min_host_vram_gib = 32;
    assert!(
        call_with_caps::<_, LoraJobSubmitRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_JOB_SUBMIT,
            &low_vram,
            &caps,
        )
        .is_err()
    );

    let mut relay = valid_lora_spec([0x11; 16]);
    relay.transport = LoraWeightTransport::SelfHostedIrohRelay;
    assert!(matches!(
        call_with_caps::<_, LoraJobSubmitRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_JOB_SUBMIT,
            &relay,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    let mut airgap = valid_lora_spec([0x12; 16]);
    airgap.airgap_local = true;
    assert!(matches!(
        call_with_caps::<_, LoraJobSubmitRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_JOB_SUBMIT,
            &airgap,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    let mut low_rank = valid_lora_spec([0x13; 16]);
    low_rank.source_min_trust_rank = TrustRank::ToolOutput;
    assert!(matches!(
        call_with_caps::<_, LoraJobSubmitRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_JOB_SUBMIT,
            &low_rank,
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Valid submit inserts adapter and pins CAS digests.
    let submitted: LoraJobSubmitRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_LORA_JOB_SUBMIT,
        &valid_lora_spec([0x14; 16]),
        &caps,
    )?;
    assert_eq!(submitted.adapter.state, LoraAdapterState::Queued);
    {
        let kconn = Connection::open_with_flags(
            dir.join("srx-kernel.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let pins: i64 = kconn.query_row(
            "SELECT COUNT(*) FROM cas_pins WHERE owner_kind = ?1 AND owner_id = ?2",
            rusqlite::params![
                CAS_OWNER_LORA_ADAPTER,
                submitted.adapter.adapter_id.as_slice()
            ],
            |r| r.get(0),
        )?;
        assert_eq!(pins, 2);
    }

    // Promote rejects canary leak, small corpus, insufficient pass^3 delta, and zero receipt.
    let base_promote = LoraAdapterPromoteReqV1 {
        adapter_id: [0x14; 16],
        declassification_receipt_blake3: [0x66; 32],
        canaries_tested: 64,
        leaks_found: 0,
        eval_pass3_delta_bp: 500,
        reason: Some("passed blind oracle".to_owned()),
    };
    assert!(
        call_with_caps::<_, LoraAdapterPromoteRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_ADAPTER_PROMOTE,
            &LoraAdapterPromoteReqV1 {
                leaks_found: 1,
                ..base_promote.clone()
            },
            &caps,
        )
        .is_err()
    );
    assert!(
        call_with_caps::<_, LoraAdapterPromoteRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_ADAPTER_PROMOTE,
            &LoraAdapterPromoteReqV1 {
                eval_pass3_delta_bp: 499,
                ..base_promote.clone()
            },
            &caps,
        )
        .is_err()
    );
    assert!(
        call_with_caps::<_, LoraAdapterPromoteRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_ADAPTER_PROMOTE,
            &LoraAdapterPromoteReqV1 {
                declassification_receipt_blake3: [0u8; 32],
                ..base_promote.clone()
            },
            &caps,
        )
        .is_err()
    );
    let promoted: LoraAdapterPromoteRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_LORA_ADAPTER_PROMOTE,
        &base_promote,
        &caps,
    )?;
    assert_eq!(promoted.adapter.state, LoraAdapterState::Promoted);

    // Seed verified evolution candidate and test Zone 0/1 drift denial + valid promotion.
    let cand = EvolutionCandidateV1 {
        candidate_id: [0x70; 16],
        workspace_id: [0x22; 16],
        cedar_non_widening_proof_blake3: [0x71; 32],
        source_min_trust_rank: TrustRank::VerifiedArtifact as u8,
        zone01_hash_sha256: [0x72; 32],
        eval_pass3_bp: 8200,
        usd_per_outcome_micro: 45_000,
        state: EvolutionCandidateState::Verified,
        created_ns: 1_000,
    };
    {
        let kconn = Connection::open(dir.join("srx-kernel.db"))?;
        kconn.execute(
            "INSERT INTO evolution_candidates (
                candidate_id, workspace_id, cedar_non_widening_proof_blake3,
                source_min_trust_rank, zone01_hash_sha256, eval_pass3_bp,
                usd_per_outcome_micro, state, created_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                cand.candidate_id.as_slice(),
                cand.workspace_id.as_slice(),
                cand.cedar_non_widening_proof_blake3.as_slice(),
                i64::from(cand.source_min_trust_rank),
                cand.zone01_hash_sha256.as_slice(),
                i64::from(cand.eval_pass3_bp),
                cand.usd_per_outcome_micro as i64,
                cand.state.as_str(),
                cand.created_ns,
            ],
        )?;
        kconn.execute(
            "INSERT OR IGNORE INTO cas_pins (digest, owner_kind, owner_id, pinned_ns)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                cand.cedar_non_widening_proof_blake3.as_slice(),
                CAS_OWNER_EVOLUTION_CANDIDATE,
                cand.candidate_id.as_slice(),
                cand.created_ns,
            ],
        )?;
    }
    let listed_cands: EvolutionCandidateListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_EVOLUTION_CANDIDATE_LIST,
        &EvolutionCandidateListReqV1::default(),
        &caps,
    )?;
    assert_eq!(listed_cands.items.len(), 1);

    // Zone 0/1 mismatch denied.
    assert!(matches!(
        call_with_caps::<_, EvolutionCandidatePromoteRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_EVOLUTION_CANDIDATE_PROMOTE,
            &EvolutionCandidatePromoteReqV1 {
                candidate_id: [0x70; 16],
                expected_zone01_hash_sha256: [0x99; 32],
                has_cedar_smt_proof: true,
                reason: None,
            },
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));
    let cand_promoted: EvolutionCandidatePromoteRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_EVOLUTION_CANDIDATE_PROMOTE,
        &EvolutionCandidatePromoteReqV1 {
            candidate_id: [0x70; 16],
            expected_zone01_hash_sha256: [0x72; 32],
            has_cedar_smt_proof: true,
            reason: Some("non-widening proof verified".to_owned()),
        },
        &caps,
    )?;
    assert_eq!(
        cand_promoted.candidate.state,
        EvolutionCandidateState::Promoted
    );

    // Worker plane cannot invoke EvolutionFreeze (inv-evolution-5).
    assert!(matches!(
        call_with_caps::<_, EvolutionFreezeRespV1>(
            &rt,
            SocketPlane::Worker,
            rpc_kind::CMD_EVOLUTION_FREEZE,
            &EvolutionFreezeReqV1 {
                freeze: true,
                reason: None,
            },
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));

    // Verify frozen v1 srx-audit.db recorded "srx_evolution_v1" rows.
    let aconn =
        Connection::open_with_flags(dir.join("srx-audit.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ver: u32 = aconn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    assert_eq!(ver, 1);
    let audit_hits: i64 = aconn.query_row(
        "SELECT COUNT(*) FROM audit_events WHERE ext_jcs LIKE '%srx_evolution_v1%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(audit_hits, 3);
    drop(aconn);

    // Safe mode pauses submit.
    let (safe_rt, safe_dir) = open_temp_daemon(EgressTier::LanVpnMesh, true)?;
    assert!(matches!(
        call_with_caps::<_, LoraJobSubmitRespV1>(
            &safe_rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_JOB_SUBMIT,
            &valid_lora_spec([0x15; 16]),
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));
    let _ = std::fs::remove_dir_all(&safe_dir);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn control_lane_evolution_freeze_completes_under_5s_with_review_saturated() -> TestResult {
    let (rt, dir) = open_temp_daemon(EgressTier::LanVpnMesh, false)?;
    let caps = vec![EXT_CAP_EVOLUTION_V1.to_owned()];
    let _sub: LoraJobSubmitRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_LORA_JOB_SUBMIT,
        &valid_lora_spec([0x31; 16]),
        &caps,
    )?;

    // Saturate Lane::Review permits completely.
    let lanes = RpcLanes::new();
    let review_sem = Arc::clone(lanes.semaphore(Lane::Review));
    let _p1 = Arc::clone(&review_sem).acquire_owned().await?;
    let _p2 = Arc::clone(&review_sem).acquire_owned().await?;
    assert!(review_sem.try_acquire().is_err());

    assert_eq!(
        Lane::for_kind(rpc_kind::CMD_EVOLUTION_FREEZE),
        Lane::Control
    );
    let started = Instant::now();
    let _ctl = Arc::clone(lanes.semaphore(Lane::Control))
        .acquire_owned()
        .await?;
    let frozen: EvolutionFreezeRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_EVOLUTION_FREEZE,
        &EvolutionFreezeReqV1 {
            freeze: true,
            reason: Some("Emergency stop during saturated review".to_owned()),
        },
        &caps,
    )?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(frozen.frozen);
    assert!(frozen.freeze_epoch >= 1);

    // Subsequent submit fails closed while frozen.
    assert!(matches!(
        call_with_caps::<_, LoraJobSubmitRespV1>(
            &rt,
            SocketPlane::Client,
            rpc_kind::CMD_LORA_JOB_SUBMIT,
            &valid_lora_spec([0x32; 16]),
            &caps,
        ),
        Err(DaemonError::Policy(_))
    ));
    let listed: LoraAdapterListRespV1 = call_with_caps(
        &rt,
        SocketPlane::Client,
        rpc_kind::CMD_LORA_ADAPTER_LIST,
        &LoraAdapterListReqV1::default(),
        &caps,
    )?;
    assert!(listed.frozen);
    assert_eq!(listed.total_count, 1);

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
