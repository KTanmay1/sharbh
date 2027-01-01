#![cfg(unix)]
#![forbid(unsafe_code)]

//! Live UDS integration test for `CapFlags::QUOTA_POOL_V1` (`0x032C..=0x032F`).

use srx_proto::rpc_kind::{
    CMD_LLM_POOL_HYDRATE, CMD_LLM_POOL_SYNC, CMD_POOL_ACTION, CMD_POOL_STATUS, CMD_QUOTA_SUMMARY,
};
use srx_proto::{
    AuthProviderReq, CMD_AUTH_PROVIDER, CMD_SHUTDOWN, CapFlags, LlmPoolHydrateResp, LocalRpcClient,
    PoolActionReq, PoolActionResp, PoolStatusResp, QuotaSummaryResp, SocketPlane,
    account_fingerprint, canonical_account_id,
};
use srxd::{DaemonConfig, DaemonRuntime, server::serve_daemon};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // The macOS clock ticks in microseconds, so parallel tests can read the same value. The name
    // stays short because the directory holds Unix sockets.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srxd-ql-{tag}-{nanos}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

#[tokio::test]
async fn live_uds_quota_pool_plane_isolation_5d_window_cas_and_kiosk_denial() {
    assert_eq!(CapFlags::QUOTA_POOL_V1.bits(), 1u64 << 28);

    let state_dir = temp_dir("state");
    let work_dir = temp_dir("work");
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime: {e}")),
    );
    let client_sock = rt.client_sock.clone();
    let admin_sock = rt.admin_sock.clone();
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    for _ in 0..40 {
        if client_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client_sock_t = client_sock.clone();
    let admin_sock_t = admin_sock.clone();
    tokio::task::spawn_blocking(move || {
        let mut client = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client: {e}"));
        let mut admin = LocalRpcClient::connect(&admin_sock_t, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));

        // Register two OS-keychain-backed provider accounts (zero raw secrets).
        for (label, kref) in [
            ("work-seat", "keychain:srx-test-work-seat"),
            ("backup-seat", "keychain:srx-test-backup-seat"),
        ] {
            let body = serde_json::to_vec(&AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some(label.to_owned()),
                keyring_ref: Some(kref.to_owned()),
            })
            .unwrap_or_else(|e| panic!("encode auth add: {e}"));
            let _ = admin
                .call_raw(CMD_AUTH_PROVIDER, body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER add {label}: {e}"));
        }

        // Plane isolation: Client plane MUST reject CMD_LLM_POOL_HYDRATE.
        assert!(
            client.call_raw(CMD_LLM_POOL_HYDRATE, Vec::new()).is_err(),
            "CMD_LLM_POOL_HYDRATE must fail on SocketPlane::Client"
        );

        let work_id = canonical_account_id("openai", "work-seat");
        let work_fp = account_fingerprint(work_id);
        let backup_id = canonical_account_id("openai", "backup-seat");
        let backup_fp = account_fingerprint(backup_id);

        // Admin plane succeeds and returns non-PII 12-hex account_fp values.
        let hydrate_bytes = admin
            .call_raw(CMD_LLM_POOL_HYDRATE, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_HYDRATE admin: {e}"));
        let hydrated: LlmPoolHydrateResp = serde_json::from_slice(&hydrate_bytes)
            .unwrap_or_else(|e| panic!("decode hydrate: {e}"));
        assert_eq!(hydrated.accounts.len(), 2);
        assert!(hydrated.accounts.iter().any(|a| a.account_fp == work_fp));
        assert!(hydrated.accounts.iter().any(|a| a.account_fp == backup_fp));

        // Push a 5-day future rolling_7d window to prove >24h / 31d preservation.
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_000_000_000);
        let five_days_ns = 5i64 * 86_400 * 1_000_000_000;
        let reset_at_ns = now_ns + five_days_ns;
        let sync_payload = serde_json::json!({
            "account_id": work_id,
            "account_fp": work_fp,
            "provider": "openai",
            "handle_label": "work-seat",
            "auth_kind": "oauth",
            "status": "cooldown",
            "reason_code": "429_rate_limit",
            "consecutive_faults": 2,
            "retry_wall_ms": 60000u64,
            "cooldown_until_ns": now_ns + 60_000_000_000i64,
            "weight": 100u32,
            "trust_ring": "org_zdr",
            "draining": true,
            "quota_window": {
                "window_kind": "rolling_7d",
                "billing_class": "quota_pack",
                "trust_ring": "org_zdr",
                "source": "official_header",
                "draining": true,
                "limit_requests": 1000u64,
                "remaining_requests": 200u64,
                "limit_tokens": 500000u64,
                "remaining_tokens": 100000u64,
                "reset_at_ns": reset_at_ns,
                "pool_epoch": hydrated.pool_epoch,
                "header_parse_fallbacks": 0u32
            }
        });
        let sync_body =
            serde_json::to_vec(&sync_payload).unwrap_or_else(|e| panic!("encode sync: {e}"));
        let _ = admin
            .call_raw(CMD_LLM_POOL_SYNC, sync_body)
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));

        // Client reads summary and pool status.
        let qsum_bytes = client
            .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_QUOTA_SUMMARY: {e}"));
        let qsum: QuotaSummaryResp =
            serde_json::from_slice(&qsum_bytes).unwrap_or_else(|e| panic!("decode qsum: {e}"));
        assert!(qsum.quota_revision >= 2);
        let w = qsum
            .windows
            .iter()
            .find(|w| w.account_fp == work_fp && w.window_kind == "rolling_7d")
            .unwrap_or_else(|| panic!("missing rolling_7d window for work-seat"));
        assert_eq!(w.source, "official_header");
        assert!(w.draining);
        assert_eq!(w.reset_at_ns, Some(reset_at_ns));

        let pstat_bytes = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS: {e}"));
        let pstat: PoolStatusResp =
            serde_json::from_slice(&pstat_bytes).unwrap_or_else(|e| panic!("decode pstat: {e}"));
        assert_eq!(pstat.accounts.len(), 2);

        // Exercise drain -> undrain -> set_ring -> CAS conflict -> reset -> switch.
        let call_action = |c: &mut LocalRpcClient, req: PoolActionReq| -> PoolActionResp {
            let bytes = serde_json::to_vec(&req).unwrap_or_else(|e| panic!("encode action: {e}"));
            let out = c
                .call_raw(CMD_POOL_ACTION, bytes)
                .unwrap_or_else(|e| panic!("CMD_POOL_ACTION {}: {e}", req.action));
            serde_json::from_slice(&out).unwrap_or_else(|e| panic!("decode action resp: {e}"))
        };

        let drain_resp = call_action(
            &mut client,
            PoolActionReq {
                action: "drain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            },
        );
        assert!(drain_resp.ok);

        let undrain_resp = call_action(
            &mut client,
            PoolActionReq {
                action: "undrain".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            },
        );
        assert!(undrain_resp.ok);
        assert!(undrain_resp.quota_revision > drain_resp.quota_revision);

        let ring_resp = call_action(
            &mut client,
            PoolActionReq {
                action: "set_ring".to_owned(),
                provider: "openai".to_owned(),
                account_fp: backup_fp.clone(),
                trust_ring: Some("org_zdr".to_owned()),
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            },
        );
        assert!(ring_resp.ok);

        let cas_fail = call_action(
            &mut client,
            PoolActionReq {
                action: "reset".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: Some(999_999),
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            },
        );
        assert!(!cas_fail.ok);
        assert_eq!(cas_fail.detail, "token_epoch conflict");

        let reset_ok = call_action(
            &mut client,
            PoolActionReq {
                action: "reset".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            },
        );
        assert!(reset_ok.ok);

        let switch_ok = call_action(
            &mut client,
            PoolActionReq {
                action: "switch".to_owned(),
                provider: "openai".to_owned(),
                account_fp: backup_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            },
        );
        assert!(switch_ok.ok);

        let pin_ok = call_action(
            &mut client,
            PoolActionReq {
                action: "switch".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: Some("pin_thread".to_owned()),
                session_id: Some("sess-live-pin".to_owned()),
            },
        );
        assert!(pin_ok.ok);
        assert_eq!(pin_ok.detail, "account pinned for thread");

        let qsum_after_pin_bytes = client
            .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_QUOTA_SUMMARY post-pin: {e}"));
        let qsum_after_pin: QuotaSummaryResp = serde_json::from_slice(&qsum_after_pin_bytes)
            .unwrap_or_else(|e| panic!("decode qsum_after_pin: {e}"));
        assert_eq!(
            qsum_after_pin.active_account_fp.as_deref(),
            Some(backup_fp.as_str())
        );

        let next_ok = call_action(
            &mut client,
            PoolActionReq {
                action: "switch".to_owned(),
                provider: "openai".to_owned(),
                account_fp: work_fp.clone(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: Some("next_turn".to_owned()),
                session_id: Some("sess-live-next".to_owned()),
            },
        );
        assert!(next_ok.ok);
        assert_eq!(next_ok.detail, "account queued for next turn");

        // Confirm faults cleared on work-seat.
        let pstat2_bytes = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS post-reset: {e}"));
        let pstat2: PoolStatusResp =
            serde_json::from_slice(&pstat2_bytes).unwrap_or_else(|e| panic!("decode pstat2: {e}"));
        let work_after = pstat2
            .accounts
            .iter()
            .find(|a| a.account_fp == work_fp)
            .unwrap_or_else(|| panic!("missing work-seat post-reset"));
        assert_eq!(work_after.consecutive_faults, 0);

        // Server-side fail-closed TV kiosk denial.
        let kiosk_body = serde_json::to_vec(&PoolActionReq {
            action: "drain".to_owned(),
            provider: "openai".to_owned(),
            account_fp: backup_fp,
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: Some("tv_kiosk".to_owned()),
            scope: None,
            session_id: None,
        })
        .unwrap_or_else(|e| panic!("encode kiosk req: {e}"));
        assert!(
            client.call_raw(CMD_POOL_ACTION, kiosk_body).is_err(),
            "CMD_POOL_ACTION must fail closed for tv_kiosk"
        );

        let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
    })
    .await
    .unwrap_or_else(|e| panic!("blocking task panicked: {e}"));

    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn live_uds_header_fallback_and_reconciled_quota_sync_updates_summary_and_hydrates() {
    let state_dir = temp_dir("qf");
    let work_dir = temp_dir("qw");
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime: {e}")),
    );
    let client_sock = rt.client_sock.clone();
    let admin_sock = rt.admin_sock.clone();
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    for _ in 0..40 {
        if client_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client_sock_t = client_sock.clone();
    let admin_sock_t = admin_sock.clone();
    tokio::task::spawn_blocking(move || {
        let mut client = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client: {e}"));
        let mut admin = LocalRpcClient::connect(&admin_sock_t, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));

        let acct_id = canonical_account_id("local", "supervised-local");
        let acct_fp = account_fingerprint(acct_id);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_000_000_000);

        // Push malformed-only header fallback snapshot as local_ledger with header_parse_fallbacks = 2.
        let fallback_sync = serde_json::json!({
            "account_id": acct_id,
            "account_fp": acct_fp,
            "provider": "local",
            "handle_label": "supervised-local",
            "auth_kind": "static_api_key",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0u8,
            "retry_wall_ms": 0u64,
            "cooldown_until_ns": null,
            "weight": 1u32,
            "trust_ring": "local",
            "draining": false,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "local_free",
                "trust_ring": "local",
                "source": "local_ledger",
                "draining": false,
                "limit_requests": null,
                "remaining_requests": null,
                "limit_tokens": 50_000u64,
                "remaining_tokens": 45_000u64,
                "reset_at_ns": null,
                "pool_epoch": 1u64,
                "header_parse_fallbacks": 2u32
            }
        });
        let _ = admin
            .call_raw(
                CMD_LLM_POOL_SYNC,
                serde_json::to_vec(&fallback_sync).unwrap_or_else(|e| panic!("encode sync1: {e}")),
            )
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC fallback: {e}"));

        // Hydrate returns local_ledger window and kernel_db retains header_parse_fallbacks = 2.
        let hydrate1: LlmPoolHydrateResp = serde_json::from_slice(
            &admin
                .call_raw(CMD_LLM_POOL_HYDRATE, Vec::new())
                .unwrap_or_else(|e| panic!("hydrate1: {e}")),
        )
        .unwrap_or_else(|e| panic!("decode hydrate1: {e}"));
        let h1_q = hydrate1
            .quotas
            .iter()
            .find(|w| w.account_fp == acct_fp && w.window_kind == "rolling_5h")
            .unwrap_or_else(|| panic!("missing local_ledger rolling_5h row in hydrate1"));
        assert_eq!(h1_q.source, "local_ledger");
        assert_eq!(h1_q.remaining_tokens, Some(45_000));

        let qsum1: QuotaSummaryResp = serde_json::from_slice(
            &client
                .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
                .unwrap_or_else(|e| panic!("qsum1: {e}")),
        )
        .unwrap_or_else(|e| panic!("decode qsum1: {e}"));
        let rev1 = qsum1.quota_revision;
        let q1_w = qsum1
            .windows
            .iter()
            .find(|w| w.account_fp == acct_fp && w.window_kind == "rolling_5h")
            .unwrap_or_else(|| panic!("missing rolling_5h in qsum1"));
        assert_eq!(q1_w.source, "local_ledger");
        assert_eq!(q1_w.remaining_tokens, Some(45_000));

        // Follow-up reconciled sync with higher pool_epoch advances revision and persists reconciled values.
        let reconciled_sync = serde_json::json!({
            "account_id": acct_id,
            "account_fp": acct_fp,
            "provider": "local",
            "handle_label": "supervised-local",
            "auth_kind": "static_api_key",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0u8,
            "retry_wall_ms": 0u64,
            "cooldown_until_ns": null,
            "weight": 1u32,
            "trust_ring": "local",
            "draining": false,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "local_free",
                "trust_ring": "local",
                "source": "reconciled",
                "draining": false,
                "limit_requests": null,
                "remaining_requests": null,
                "limit_tokens": 50_000u64,
                "remaining_tokens": 42_000u64,
                "reset_at_ns": now_ns + 3_600_000_000_000i64,
                "pool_epoch": 2u64,
                "header_parse_fallbacks": 2u32
            }
        });
        let _ = admin
            .call_raw(
                CMD_LLM_POOL_SYNC,
                serde_json::to_vec(&reconciled_sync)
                    .unwrap_or_else(|e| panic!("encode sync2: {e}")),
            )
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC reconciled: {e}"));

        let qsum2: QuotaSummaryResp = serde_json::from_slice(
            &client
                .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
                .unwrap_or_else(|e| panic!("qsum2: {e}")),
        )
        .unwrap_or_else(|e| panic!("decode qsum2: {e}"));
        assert!(qsum2.quota_revision > rev1);
        let q2_w = qsum2
            .windows
            .iter()
            .find(|w| w.account_fp == acct_fp && w.window_kind == "rolling_5h")
            .unwrap_or_else(|| panic!("missing rolling_5h in qsum2"));
        assert_eq!(q2_w.source, "reconciled");
        assert_eq!(q2_w.remaining_tokens, Some(42_000));

        let hydrate2: LlmPoolHydrateResp = serde_json::from_slice(
            &admin
                .call_raw(CMD_LLM_POOL_HYDRATE, Vec::new())
                .unwrap_or_else(|e| panic!("hydrate2: {e}")),
        )
        .unwrap_or_else(|e| panic!("decode hydrate2: {e}"));
        let h2_q = hydrate2
            .quotas
            .iter()
            .find(|w| w.account_fp == acct_fp && w.window_kind == "rolling_5h")
            .unwrap_or_else(|| panic!("missing reconciled rolling_5h in hydrate2"));
        assert_eq!(h2_q.source, "reconciled");
        assert_eq!(h2_q.remaining_tokens, Some(42_000));

        let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
    })
    .await
    .unwrap_or_else(|e| panic!("blocking task panicked: {e}"));

    shutdown.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    drop(rt);
    let db = srx_store::KernelStore::open_read_only(&state_dir.join("srx-kernel.db"))
        .unwrap_or_else(|e| panic!("reopen kernel_db: {e}"));
    let rows = db
        .list_llm_account_quota_states()
        .unwrap_or_else(|e| panic!("list quota states: {e}"));
    let acct_id = canonical_account_id("local", "supervised-local");
    let stored = rows
        .iter()
        .find(|r| r.account_id == acct_id && r.window_kind == "rolling_5h")
        .unwrap_or_else(|| panic!("missing stored quota row"));
    assert_eq!(stored.header_parse_fallbacks, 2);
    assert_eq!(stored.source, "reconciled");
    assert_eq!(stored.remaining_tokens, Some(42_000));
    drop(db);
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn live_uds_bump_quota_revision_pushes_quota_updated_over_events_subscribe() {
    use srx_proto::{CMD_EVENTS_SUBSCRIBE, DaemonEventFrame, EventsSubscribeReq};

    let state_dir = temp_dir("qe");
    let work_dir = temp_dir("qw2");
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime: {e}")),
    );
    let client_sock = rt.client_sock.clone();
    let admin_sock = rt.admin_sock.clone();
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    for _ in 0..40 {
        if client_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client_sock_t = client_sock.clone();
    let admin_sock_t = admin_sock.clone();
    tokio::task::spawn_blocking(move || {
        let mut sub = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect sub: {e}"));
        sub.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap_or_else(|e| panic!("set timeout: {e}"));
        let sub_req = serde_json::to_vec(&EventsSubscribeReq {
            last_seq: 0,
            topics: vec!["quota.updated".to_owned()],
        })
        .unwrap_or_else(|e| panic!("encode sub: {e}"));
        let _ = sub
            .call_raw(CMD_EVENTS_SUBSCRIBE, sub_req)
            .unwrap_or_else(|e| panic!("subscribe: {e}"));

        let mut admin = LocalRpcClient::connect(&admin_sock_t, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));
        let acct_id = canonical_account_id("local", "push-check");
        let acct_fp = account_fingerprint(acct_id);
        let sync_body = serde_json::to_vec(&serde_json::json!({
            "account_id": acct_id,
            "account_fp": acct_fp,
            "provider": "local",
            "handle_label": "push-check",
            "auth_kind": "static_api_key",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0u8,
            "retry_wall_ms": 0u64,
            "cooldown_until_ns": null,
            "weight": 1u32,
            "trust_ring": "local",
            "draining": false,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "local_free",
                "trust_ring": "local",
                "source": "local_ledger",
                "draining": false,
                "limit_requests": null,
                "remaining_requests": null,
                "limit_tokens": 1000u64,
                "remaining_tokens": 900u64,
                "reset_at_ns": null,
                "pool_epoch": 1u64,
                "header_parse_fallbacks": 0u32
            }
        }))
        .unwrap_or_else(|e| panic!("encode sync: {e}"));
        let _ = admin
            .call_raw(CMD_LLM_POOL_SYNC, sync_body)
            .unwrap_or_else(|e| panic!("CMD_LLM_POOL_SYNC: {e}"));

        let mut saw_event = None;
        for _ in 0..6 {
            if let Ok(Some((_hdr, env))) = sub.try_recv_push()
                && env.kind == CMD_EVENTS_SUBSCRIBE
            {
                let frame: DaemonEventFrame = serde_json::from_slice(&env.body_bytes)
                    .unwrap_or_else(|e| panic!("decode push frame: {e}"));
                saw_event = Some(frame);
                break;
            }
        }
        let frame = saw_event.unwrap_or_else(|| panic!("expected quota.updated push frame"));
        assert_eq!(frame.topic, "quota.updated");
        let parsed: serde_json::Value = serde_json::from_str(&frame.payload_json)
            .unwrap_or_else(|e| panic!("decode payload_json: {e}"));
        assert!(parsed["quota_revision"].as_u64().is_some_and(|r| r >= 2));
        assert!(!frame.payload_json.contains('@'));

        let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
    })
    .await
    .unwrap_or_else(|e| panic!("blocking task panicked: {e}"));

    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn live_srxd_active_account_cross_provider_switch_and_drain_failover() {
    let state_dir = temp_dir("qa");
    let work_dir = temp_dir("qw3");
    let rt = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime: {e}")),
    );
    let client_sock = rt.client_sock.clone();
    let admin_sock = rt.admin_sock.clone();
    let shutdown = Arc::new(Notify::new());
    let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

    for _ in 0..40 {
        if client_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let client_sock_t = client_sock.clone();
    let admin_sock_t = admin_sock.clone();
    tokio::task::spawn_blocking(move || {
        let mut admin = LocalRpcClient::connect(&admin_sock_t, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin: {e}"));
        let mut client = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client: {e}"));

        for (provider, label) in [("anthropic", "work"), ("openai", "work")] {
            let body = serde_json::to_vec(&AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some(provider.to_owned()),
                account_label: Some(label.to_owned()),
                keyring_ref: Some(format!("keychain:srx-test-{provider}-{label}")),
            })
            .unwrap_or_else(|e| panic!("encode add: {e}"));
            let _ = admin
                .call_raw(CMD_AUTH_PROVIDER, body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER add {provider}/{label}: {e}"));
            std::thread::sleep(Duration::from_millis(2));
        }

        let anth_fp = account_fingerprint(canonical_account_id("anthropic", "work"));
        let openai_fp = account_fingerprint(canonical_account_id("openai", "work"));

        let call_action = |c: &mut LocalRpcClient, action: &str, prov: &str, fp: &str| {
            let bytes = serde_json::to_vec(&PoolActionReq {
                action: action.to_owned(),
                provider: prov.to_owned(),
                account_fp: fp.to_owned(),
                trust_ring: None,
                expected_token_epoch: None,
                surface_kind: Some("desktop_gui".to_owned()),
                scope: None,
                session_id: None,
            })
            .unwrap_or_else(|e| panic!("encode action: {e}"));
            let out = c
                .call_raw(CMD_POOL_ACTION, bytes)
                .unwrap_or_else(|e| panic!("CMD_POOL_ACTION {action}: {e}"));
            let resp: PoolActionResp =
                serde_json::from_slice(&out).unwrap_or_else(|e| panic!("decode action: {e}"));
            assert!(resp.ok, "{resp:?}");
        };
        let get_qsum = |c: &mut LocalRpcClient| -> QuotaSummaryResp {
            let out = c
                .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
                .unwrap_or_else(|e| panic!("CMD_QUOTA_SUMMARY: {e}"));
            serde_json::from_slice(&out).unwrap_or_else(|e| panic!("decode qsum: {e}"))
        };

        // Switch to openai/work: must beat alphabetically earlier anthropic/work.
        std::thread::sleep(Duration::from_millis(2));
        call_action(&mut client, "switch", "openai", &openai_fp);
        let q1 = get_qsum(&mut client);
        assert_eq!(q1.active_provider.as_deref(), Some("openai"));
        assert_eq!(q1.active_account_fp.as_deref(), Some(openai_fp.as_str()));

        // Drain openai/work: must fail over immediately to healthy anthropic/work.
        std::thread::sleep(Duration::from_millis(2));
        call_action(&mut client, "drain", "openai", &openai_fp);
        let q2 = get_qsum(&mut client);
        assert_eq!(q2.active_provider.as_deref(), Some("anthropic"));
        assert_eq!(q2.active_account_fp.as_deref(), Some(anth_fp.as_str()));

        let get_pstat = |c: &mut LocalRpcClient| -> PoolStatusResp {
            let out = c
                .call_raw(CMD_POOL_STATUS, Vec::new())
                .unwrap_or_else(|e| panic!("CMD_POOL_STATUS: {e}"));
            serde_json::from_slice(&out).unwrap_or_else(|e| panic!("decode pstat: {e}"))
        };

        // Switch back to drained openai/work: must clear draining and promote openai/work.
        std::thread::sleep(Duration::from_millis(2));
        call_action(&mut client, "switch", "openai", &openai_fp);
        let q3 = get_qsum(&mut client);
        assert_eq!(q3.active_provider.as_deref(), Some("openai"));
        assert_eq!(q3.active_account_fp.as_deref(), Some(openai_fp.as_str()));
        let p3 = get_pstat(&mut client);
        let oai3 = p3
            .accounts
            .iter()
            .find(|a| a.provider == "openai" && a.account_fp == openai_fp)
            .unwrap_or_else(|| panic!("expected openai/work in pool status"));
        assert!(!oai3.draining);
        assert_eq!(oai3.cooldown_until_ns, None);

        // Drain then reset openai/work: reset must clear draining too.
        std::thread::sleep(Duration::from_millis(2));
        call_action(&mut client, "drain", "openai", &openai_fp);
        call_action(&mut client, "reset", "openai", &openai_fp);
        let p4 = get_pstat(&mut client);
        let oai4 = p4
            .accounts
            .iter()
            .find(|a| a.provider == "openai" && a.account_fp == openai_fp)
            .unwrap_or_else(|| panic!("expected openai/work in pool status after reset"));
        assert_eq!(oai4.status, "healthy");
        assert!(!oai4.draining);

        let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
    })
    .await
    .unwrap_or_else(|e| panic!("blocking task panicked: {e}"));

    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn live_srxd_fences_stale_pool_sync_and_seeds_quota_revision_across_restart() {
    let state_dir = temp_dir("qf");
    let work_dir = temp_dir("qw4");
    let account_id = canonical_account_id("openai", "work-fence");
    let account_fp = account_fingerprint(account_id);

    let stamped_rev = {
        let rt = Arc::new(
            DaemonRuntime::open(DaemonConfig::zero_config(
                state_dir.clone(),
                work_dir.clone(),
            ))
            .unwrap_or_else(|e| panic!("open runtime 1: {e}")),
        );
        let client_sock = rt.client_sock.clone();
        let admin_sock = rt.admin_sock.clone();
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

        for _ in 0..40 {
            if client_sock.exists() && admin_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let fp_t = account_fp.clone();
        let rev = tokio::task::spawn_blocking(move || {
            let mut admin = LocalRpcClient::connect(&admin_sock, SocketPlane::Admin)
                .unwrap_or_else(|e| panic!("connect admin: {e}"));
            let mut client = LocalRpcClient::connect(&client_sock, SocketPlane::Client)
                .unwrap_or_else(|e| panic!("connect client: {e}"));

            let add_body = serde_json::to_vec(&AuthProviderReq {
                action: "add".to_owned(),
                provider_id: Some("openai".to_owned()),
                account_label: Some("work-fence".to_owned()),
                keyring_ref: Some("keychain:srx-test-fence".to_owned()),
            })
            .unwrap_or_else(|e| panic!("encode add: {e}"));
            let _ = admin
                .call_raw(CMD_AUTH_PROVIDER, add_body)
                .unwrap_or_else(|e| panic!("CMD_AUTH_PROVIDER add: {e}"));

            // Seed initial quota row at pool_epoch 1.
            let seed_sync = serde_json::to_vec(&serde_json::json!({
                "account_id": account_id,
                "account_fp": fp_t,
                "provider": "openai",
                "handle_label": "work-fence",
                "auth_kind": "oauth",
                "status": "healthy",
                "reason_code": null,
                "consecutive_faults": 0,
                "retry_wall_ms": 0,
                "cooldown_until_ns": null,
                "weight": 100,
                "pool_epoch": 1,
                "quota_window": {
                    "window_kind": "rolling_5h",
                    "billing_class": "quota_pack",
                    "trust_ring": "personal",
                    "source": "official_header",
                    "draining": false,
                    "limit_requests": 100,
                    "remaining_requests": 90,
                    "limit_tokens": null,
                    "remaining_tokens": null,
                    "reset_at_ns": null,
                    "pool_epoch": 1,
                    "header_parse_fallbacks": 0
                }
            }))
            .unwrap_or_else(|e| panic!("encode seed sync: {e}"));
            let seed_out = admin
                .call_raw(CMD_LLM_POOL_SYNC, seed_sync)
                .unwrap_or_else(|e| panic!("seed sync: {e}"));
            let seed_val: serde_json::Value =
                serde_json::from_slice(&seed_out).unwrap_or_else(|e| panic!("decode seed: {e}"));
            assert_eq!(seed_val["ok"], true);

            // Operator sets org_zdr and draining; both stamp monotonic pool_epoch.
            let do_action = |c: &mut LocalRpcClient, action: &str, ring: Option<&str>| -> u64 {
                let bytes = serde_json::to_vec(&PoolActionReq {
                    action: action.to_owned(),
                    provider: "openai".to_owned(),
                    account_fp: fp_t.clone(),
                    trust_ring: ring.map(str::to_owned),
                    expected_token_epoch: None,
                    surface_kind: Some("desktop_gui".to_owned()),
                    scope: None,
                    session_id: None,
                })
                .unwrap_or_else(|e| panic!("encode action: {e}"));
                let out = c
                    .call_raw(CMD_POOL_ACTION, bytes)
                    .unwrap_or_else(|e| panic!("CMD_POOL_ACTION {action}: {e}"));
                let resp: PoolActionResp =
                    serde_json::from_slice(&out).unwrap_or_else(|e| panic!("decode action: {e}"));
                assert!(resp.ok, "{resp:?}");
                resp.quota_revision
            };
            let _ = do_action(&mut client, "set_ring", Some("org_zdr"));
            let latest_rev = do_action(&mut client, "drain", None);

            // Stale worker sync carrying pool_epoch 1 must be rejected and preserve org_zdr + draining.
            let stale_sync = serde_json::to_vec(&serde_json::json!({
                "account_id": account_id,
                "account_fp": fp_t,
                "provider": "openai",
                "handle_label": "work-fence",
                "auth_kind": "oauth",
                "status": "healthy",
                "reason_code": null,
                "consecutive_faults": 0,
                "retry_wall_ms": 0,
                "cooldown_until_ns": null,
                "weight": 100,
                "trust_ring": "personal",
                "draining": false,
                "pool_epoch": 1
            }))
            .unwrap_or_else(|e| panic!("encode stale sync: {e}"));
            let stale_out = admin
                .call_raw(CMD_LLM_POOL_SYNC, stale_sync)
                .unwrap_or_else(|e| panic!("stale sync: {e}"));
            let stale_val: serde_json::Value =
                serde_json::from_slice(&stale_out).unwrap_or_else(|e| panic!("decode stale: {e}"));
            assert_eq!(stale_val["ok"], false);

            let p_out = client
                .call_raw(CMD_POOL_STATUS, Vec::new())
                .unwrap_or_else(|e| panic!("CMD_POOL_STATUS: {e}"));
            let pstat: PoolStatusResp =
                serde_json::from_slice(&p_out).unwrap_or_else(|e| panic!("decode pstat: {e}"));
            let row = pstat
                .accounts
                .iter()
                .find(|a| a.provider == "openai" && a.account_fp == fp_t)
                .unwrap_or_else(|| panic!("expected work-fence row"));
            assert!(row.draining);
            assert_eq!(row.trust_ring, "org_zdr");

            let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
            latest_rev
        })
        .await
        .unwrap_or_else(|e| panic!("blocking task 1 panicked: {e}"));

        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
        rev
    };

    // Reopen daemon on the same state_dir and confirm quota_revision was seeded from SQLite.
    let rt2 = Arc::new(
        DaemonRuntime::open(DaemonConfig::zero_config(
            state_dir.clone(),
            work_dir.clone(),
        ))
        .unwrap_or_else(|e| panic!("open runtime 2: {e}")),
    );
    let client_sock2 = rt2.client_sock.clone();
    let admin_sock2 = rt2.admin_sock.clone();
    let shutdown2 = Arc::new(Notify::new());
    let server_task2 = tokio::spawn(serve_daemon(Arc::clone(&rt2), Arc::clone(&shutdown2)));

    for _ in 0..40 {
        if client_sock2.exists() && admin_sock2.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    tokio::task::spawn_blocking(move || {
        let mut admin = LocalRpcClient::connect(&admin_sock2, SocketPlane::Admin)
            .unwrap_or_else(|e| panic!("connect admin 2: {e}"));
        let mut client = LocalRpcClient::connect(&client_sock2, SocketPlane::Client)
            .unwrap_or_else(|e| panic!("connect client 2: {e}"));

        let q_out = client
            .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_QUOTA_SUMMARY 2: {e}"));
        let qsum: QuotaSummaryResp =
            serde_json::from_slice(&q_out).unwrap_or_else(|e| panic!("decode qsum 2: {e}"));
        assert!(
            qsum.quota_revision >= stamped_rev,
            "expected seeded quota_revision >= {stamped_rev}, got {}",
            qsum.quota_revision
        );

        let fresh_sync = serde_json::to_vec(&serde_json::json!({
            "account_id": account_id,
            "account_fp": account_fp,
            "provider": "openai",
            "handle_label": "work-fence",
            "auth_kind": "oauth",
            "status": "healthy",
            "reason_code": null,
            "consecutive_faults": 0,
            "retry_wall_ms": 0,
            "cooldown_until_ns": null,
            "weight": 100,
            "pool_epoch": qsum.quota_revision,
            "quota_window": {
                "window_kind": "rolling_5h",
                "billing_class": "quota_pack",
                "trust_ring": "org_zdr",
                "source": "official_header",
                "draining": true,
                "limit_requests": 100,
                "remaining_requests": 55,
                "limit_tokens": null,
                "remaining_tokens": null,
                "reset_at_ns": null,
                "pool_epoch": qsum.quota_revision,
                "header_parse_fallbacks": 0
            }
        }))
        .unwrap_or_else(|e| panic!("encode fresh sync: {e}"));
        let fresh_out = admin
            .call_raw(CMD_LLM_POOL_SYNC, fresh_sync)
            .unwrap_or_else(|e| panic!("fresh sync: {e}"));
        let fresh_val: serde_json::Value =
            serde_json::from_slice(&fresh_out).unwrap_or_else(|e| panic!("decode fresh: {e}"));
        assert_eq!(fresh_val["ok"], true);

        let q_out2 = client
            .call_raw(CMD_QUOTA_SUMMARY, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_QUOTA_SUMMARY 3: {e}"));
        let qsum2: QuotaSummaryResp =
            serde_json::from_slice(&q_out2).unwrap_or_else(|e| panic!("decode qsum 3: {e}"));
        let win = qsum2
            .windows
            .iter()
            .find(|w| {
                w.provider == "openai"
                    && w.account_fp == account_fp
                    && w.window_kind == "rolling_5h"
            })
            .unwrap_or_else(|| panic!("expected rolling_5h window"));
        assert_eq!(win.remaining_requests, Some(55));
        assert!(win.draining);
        assert_eq!(win.trust_ring, "org_zdr");

        // Syncing an elapsed cooldown must auto-recover to "healthy" on hydrate/status/summary.
        let past_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_750_000_000_000_000_000)
            .saturating_sub(60_000_000_000);
        let expired_cd_sync = serde_json::to_vec(&serde_json::json!({
            "account_id": account_id,
            "account_fp": account_fp,
            "provider": "openai",
            "handle_label": "work-fence",
            "auth_kind": "oauth",
            "status": "cooldown",
            "reason_code": "429_rate_limit",
            "consecutive_faults": 1,
            "retry_wall_ms": 0,
            "cooldown_until_ns": past_ns,
            "weight": 100,
            "pool_epoch": qsum2.quota_revision.saturating_add(1)
        }))
        .unwrap_or_else(|e| panic!("encode expired cooldown sync: {e}"));
        let expired_out = admin
            .call_raw(CMD_LLM_POOL_SYNC, expired_cd_sync)
            .unwrap_or_else(|e| panic!("expired cooldown sync: {e}"));
        let expired_val: serde_json::Value =
            serde_json::from_slice(&expired_out).unwrap_or_else(|e| panic!("decode expired: {e}"));
        assert_eq!(expired_val["ok"], true);
        let p_out_rec = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS rec: {e}"));
        let pstat_rec: PoolStatusResp =
            serde_json::from_slice(&p_out_rec).unwrap_or_else(|e| panic!("decode pstat rec: {e}"));
        let row_rec = pstat_rec
            .accounts
            .iter()
            .find(|a| a.provider == "openai" && a.account_fp == account_fp)
            .unwrap_or_else(|| panic!("expected recovered work-fence row"));
        assert_eq!(row_rec.status, "healthy");
        assert_eq!(row_rec.cooldown_until_ns, None);
        assert_eq!(row_rec.reason_code, None);

        // pin_thread override appears in CMD_POOL_STATUS and unpin clears it without mutating default.
        let pin_bytes = serde_json::to_vec(&PoolActionReq {
            action: "switch".to_owned(),
            provider: "openai".to_owned(),
            account_fp: account_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: Some("desktop_gui".to_owned()),
            scope: Some("pin_thread".to_owned()),
            session_id: Some("live-sess-1".to_owned()),
        })
        .unwrap_or_else(|e| panic!("encode pin: {e}"));
        let pin_out = client
            .call_raw(CMD_POOL_ACTION, pin_bytes)
            .unwrap_or_else(|e| panic!("CMD_POOL_ACTION pin: {e}"));
        let pin_resp: PoolActionResp =
            serde_json::from_slice(&pin_out).unwrap_or_else(|e| panic!("decode pin: {e}"));
        assert!(pin_resp.ok, "{pin_resp:?}");

        let p_pin_out = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS pin: {e}"));
        let p_pin: PoolStatusResp =
            serde_json::from_slice(&p_pin_out).unwrap_or_else(|e| panic!("decode pstat pin: {e}"));
        assert_eq!(
            p_pin.session_overrides,
            vec![srx_proto::PoolSessionOverrideDto {
                session_id: "live-sess-1".to_owned(),
                provider: "openai".to_owned(),
                account_fp: account_fp.clone(),
                scope: "pin_thread".to_owned(),
            }]
        );

        let unpin_bytes = serde_json::to_vec(&PoolActionReq {
            action: "unpin".to_owned(),
            provider: "openai".to_owned(),
            account_fp: account_fp.clone(),
            trust_ring: None,
            expected_token_epoch: None,
            surface_kind: Some("desktop_gui".to_owned()),
            scope: None,
            session_id: Some("live-sess-1".to_owned()),
        })
        .unwrap_or_else(|e| panic!("encode unpin: {e}"));
        let unpin_out = client
            .call_raw(CMD_POOL_ACTION, unpin_bytes)
            .unwrap_or_else(|e| panic!("CMD_POOL_ACTION unpin: {e}"));
        let unpin_resp: PoolActionResp =
            serde_json::from_slice(&unpin_out).unwrap_or_else(|e| panic!("decode unpin: {e}"));
        assert!(unpin_resp.ok, "{unpin_resp:?}");
        assert_eq!(unpin_resp.detail, "session override cleared");

        let p_after_out = client
            .call_raw(CMD_POOL_STATUS, Vec::new())
            .unwrap_or_else(|e| panic!("CMD_POOL_STATUS after unpin: {e}"));
        let p_after: PoolStatusResp = serde_json::from_slice(&p_after_out)
            .unwrap_or_else(|e| panic!("decode pstat after unpin: {e}"));
        assert!(p_after.session_overrides.is_empty());

        let _ = admin.call_raw(CMD_SHUTDOWN, Vec::new());
    })
    .await
    .unwrap_or_else(|e| panic!("blocking task 2 panicked: {e}"));

    let _ = tokio::time::timeout(Duration::from_secs(5), server_task2).await;
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
}
