use ed25519_dalek::SigningKey;
use srx_policy::{OrgQuorumTrustRoot, sign_org_freeze_clear_v1, sign_org_freeze_v1};
use srx_proto::{
    CMD_ORG_FREEZE, CMD_ORG_FREEZE_CLEAR, EmergencyFreezeFrameV1, OrgFreezeClearReq,
    OrgFreezeStatusResp, OrgKeySig, RpcEnvelope, SocketPlane,
};
use srx_store::{
    AuditCategory, AuditStore, BOOTSTRAP_ORG_SCOPE, BootstrapExtV1, BreakerConfig, KernelStore,
    OutboxRelay as _, SqliteOutboxRelay,
};
use srxd::{DAEMON_PROTO_VERSION, DaemonConfig, DaemonRuntime};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srxd-bootstrap-0cb-{tag}-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn env_json<T: serde::Serialize>(
    kind: u16,
    payload: &T,
) -> Result<RpcEnvelope, Box<dyn std::error::Error>> {
    Ok(RpcEnvelope {
        proto_version: DAEMON_PROTO_VERSION,
        kind,
        body_bytes: serde_json::to_vec(payload)?,
        ext_bytes: Vec::new(),
    })
}

#[test]
fn bootstrap_selfhost_scope_freeze_persists_audits_and_clears() -> TestResult {
    let base = make_temp_dir("scope")?;
    let state_dir = base.join("state");
    let work_dir = base.join("work");
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&work_dir)?;

    let k1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let k2 = SigningKey::from_bytes(&[0x22u8; 32]);
    let k3 = SigningKey::from_bytes(&[0x33u8; 32]);
    let mut keys = BTreeMap::new();
    keys.insert("k1".to_owned(), k1.verifying_key().to_bytes());
    keys.insert("k2".to_owned(), k2.verifying_key().to_bytes());
    keys.insert("k3".to_owned(), k3.verifying_key().to_bytes());
    let root = OrgQuorumTrustRoot {
        signer_set_epoch: 1,
        keys,
    };

    let rt = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        work_dir.clone(),
    ))?;
    rt.register_org_quorum_root(BOOTSTRAP_ORG_SCOPE, root.clone())?;
    assert!(!rt.is_bootstrap_selfhost_frozen()?);

    let future_ns = 4_000_000_000_000_000_000_i64;
    let mut freeze = EmergencyFreezeFrameV1 {
        schema_ver: 1,
        org_scope: BOOTSTRAP_ORG_SCOPE.to_owned(),
        signer_set_epoch: 1,
        policy_epoch: 3,
        selector_scope: "global".to_owned(),
        selector_value: String::new(),
        reason_code: 42,
        issued_ns: 1_000,
        expires_ns: future_ns,
        signature: OrgKeySig {
            key_id: String::new(),
            signature_hex: String::new(),
        },
    };
    freeze.signature = sign_org_freeze_v1(&freeze, "k1", &k1);
    let (f_bytes, _) = rt.handle_rpc(SocketPlane::Admin, &env_json(CMD_ORG_FREEZE, &freeze)?)?;
    let f_status: OrgFreezeStatusResp = serde_json::from_slice(&f_bytes)?;
    assert!(f_status.frozen);
    assert!(rt.is_bootstrap_selfhost_frozen()?);

    // Flush outbox while checking KernelStore directly and after reopen.
    drop(rt);
    {
        let store = KernelStore::open(&state_dir.join("srx-kernel.db"))?;
        assert!(store.is_bootstrap_selfhost_frozen()?);
        let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
        let relay = SqliteOutboxRelay::new(&store, &audit);
        let _ = relay.drain_batch(32, 2_000)?;
        let events = audit.recent_events(32, Some(AuditCategory::PolicyDecision))?;
        let boot_actions: Vec<String> = events
            .iter()
            .filter_map(|e| {
                BootstrapExtV1::extract_from_ext_jcs(&e.payload_jcs)
                    .ok()
                    .flatten()
            })
            .map(|ext| {
                assert_eq!(ext.freeze_scope.as_deref(), Some(BOOTSTRAP_ORG_SCOPE));
                ext.action
            })
            .collect();
        assert_eq!(boot_actions, vec!["freeze_scope"]);
    }

    // Reopen daemon: frozen state persists, and 2-of-3 clear records freeze_clear.
    let rt2 = DaemonRuntime::open(DaemonConfig::zero_config(
        state_dir.clone(),
        work_dir.clone(),
    ))?;
    rt2.register_org_quorum_root(BOOTSTRAP_ORG_SCOPE, root)?;
    assert!(rt2.is_bootstrap_selfhost_frozen()?);

    let mut clear = OrgFreezeClearReq {
        schema_ver: 1,
        org_scope: BOOTSTRAP_ORG_SCOPE.to_owned(),
        signer_set_epoch: 1,
        clear_epoch: 4,
        issued_ns: 2_000,
        signatures: Vec::new(),
    };
    clear.signatures = vec![
        sign_org_freeze_clear_v1(&clear, "k1", &k1),
        sign_org_freeze_clear_v1(&clear, "k2", &k2),
    ];
    let (c_bytes, _) =
        rt2.handle_rpc(SocketPlane::Admin, &env_json(CMD_ORG_FREEZE_CLEAR, &clear)?)?;
    let c_status: OrgFreezeStatusResp = serde_json::from_slice(&c_bytes)?;
    assert!(!c_status.frozen);
    assert!(!rt2.is_bootstrap_selfhost_frozen()?);
    drop(rt2);

    let store = KernelStore::open(&state_dir.join("srx-kernel.db"))?;
    assert!(!store.is_bootstrap_selfhost_frozen()?);
    let audit = AuditStore::open(&state_dir.join("srx-audit.db"), BreakerConfig::default())?;
    let relay = SqliteOutboxRelay::new(&store, &audit);
    let _ = relay.drain_batch(32, 3_000)?;
    let events = audit.recent_events(32, Some(AuditCategory::PolicyDecision))?;
    let boot_actions: Vec<String> = events
        .iter()
        .filter_map(|e| {
            BootstrapExtV1::extract_from_ext_jcs(&e.payload_jcs)
                .ok()
                .flatten()
        })
        .map(|ext| ext.action)
        .collect();
    assert_eq!(boot_actions, vec!["freeze_scope", "freeze_clear"]);

    let _ = fs::remove_dir_all(&base);
    Ok(())
}
