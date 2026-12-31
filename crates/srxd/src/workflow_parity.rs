//! Multica v0.19.0 solo workflow parity runtime helpers and RPC handlers (`ADR-0044`).

use crate::{DaemonError, DaemonRuntime, decode_json, encode_json};
use srx_kernel::{KernelError, PortLeaseRegistry as _, SilentCheckPredicate, WorkspaceTrustStore};
use srx_policy::{
    ActionRisk, AgentMode, PolicyContext, PolicyRequest, PolicyVerdict, TaskEnvPolicyContext,
    TrustRank,
};
use srx_proto::{
    AutopilotExplainDto, AutopilotExplainReq, DEFAULT_RELOAD_DEADLINE_MS, DrainReloadReq,
    DrainReloadResp, EmptyOk, EnvAction, EnvControlReq, EnvControlResp, EnvInstanceDto,
    MAX_RELOAD_DEADLINE_MS, MIN_RELOAD_DEADLINE_MS, SessionId, StepFenceMovedDto, SurfaceKind,
    WakeupDeleteReq, WakeupExplainDto, WakeupExplainReq, WakeupListReq, WakeupRuleDto,
    WakeupUpsertReq,
};
use srx_store::{WakeupRuleRecord, WakeupSkipUpdate, is_fixed_utc_offset_tz};
use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uuid::Uuid;

/// Interval between periodic wakeup skip-counter flushes (`5 min`).
pub const WAKEUP_SKIP_FLUSH_INTERVAL_NS: i64 = 300 * 1_000_000_000;
/// Hard timeout for loopback HTTP/1.0 `ready_path` probes (`1 s`).
pub const ENV_READY_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Hard response read cap for loopback HTTP/1.0 `ready_path` probes (`4 KiB`).
pub const ENV_READY_PROBE_MAX_BYTES: usize = 4096;

/// Event-driven trigger input evaluated against persisted `wakeup_rules` (`0 Hz` idle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeupTriggerEvent {
    FileDigestChanged {
        workspace_id: [u8; 16],
        path_rel: String,
        blake3_hex: String,
    },
    TaskStateChanged {
        workspace_id: [u8; 16],
        task_id_hex: String,
        new_state: String,
    },
}

/// Outcome returned by [`DaemonRuntime::tick_due_draft_schedules`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DraftScheduleTickReport {
    pub enqueued: Vec<[u8; 16]>,
    pub paused: Vec<([u8; 16], String)>,
}

/// Active leased task environment entry tracked in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningEnvInstance {
    pub workspace_id: String,
    pub env_name: String,
    pub ports: Vec<u16>,
    pub env_vars: Vec<String>,
    pub owner_pid: u32,
}

/// Sidecar runtime state for `ADR-0044` workflow parity handlers.
pub struct WorkflowParityState {
    pub reload_in_progress: AtomicBool,
    pub skip_batch: Mutex<BTreeMap<[u8; 16], WakeupSkipUpdate>>,
    pub last_skip_flush_ns: Mutex<i64>,
    pub trust_store: Mutex<WorkspaceTrustStore>,
    pub running_envs: Mutex<BTreeMap<(String, String), RunningEnvInstance>>,
}

impl Default for WorkflowParityState {
    fn default() -> Self {
        Self {
            reload_in_progress: AtomicBool::new(false),
            skip_batch: Mutex::new(BTreeMap::new()),
            last_skip_flush_ns: Mutex::new(0),
            trust_store: Mutex::new(WorkspaceTrustStore::default()),
            running_envs: Mutex::new(BTreeMap::new()),
        }
    }
}

fn parse_uuid_16(raw: &str, field: &str) -> Result<[u8; 16], DaemonError> {
    let parsed = Uuid::parse_str(raw.trim())
        .map_err(|_| DaemonError::BadRequest(format!("INVALID_ID: invalid UUID for {field}")))?;
    Ok(*parsed.as_bytes())
}

fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], DaemonError> {
    let s = raw.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DaemonError::BadRequest(format!(
            "{field} must be 64 hex chars"
        )));
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for i in 0..32 {
        let hi = (bytes[2 * i] as char)
            .to_digit(16)
            .ok_or_else(|| DaemonError::BadRequest(format!("invalid hex in {field}")))?;
        let lo = (bytes[2 * i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| DaemonError::BadRequest(format!("invalid hex in {field}")))?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn wakeup_to_dto(rec: WakeupRuleRecord) -> WakeupRuleDto {
    WakeupRuleDto {
        wakeup_id: Uuid::from_bytes(rec.wakeup_id).to_string(),
        workspace_id: Uuid::from_bytes(rec.workspace_id).to_string(),
        task_id: Uuid::from_bytes(rec.task_id).to_string(),
        trigger_kind: rec.trigger_kind,
        predicate_jcs: rec.predicate_jcs,
        max_fires: rec.max_fires,
        cooldown_secs: rec.cooldown_secs,
        deadline_ns: rec.deadline_ns,
        enabled: rec.enabled,
        breaker_paused: rec.breaker_paused,
        last_eval_ns: rec.last_eval_ns,
        last_decision_code: rec.last_decision_code,
        consecutive_skips: rec.consecutive_skips,
        pass_count: rec.pass_count,
        next_fire_ns: rec.next_fire_ns,
        created_ns: rec.created_ns,
    }
}

/// Safe-Rust loopback HTTP/1.0 GET readiness probe (`<= 1 s`, `<= 4 KiB`, no redirects, 2xx only).
pub fn probe_loopback_http10_ready(port: u16, ready_path: &str) -> Result<(), DaemonError> {
    srx_kernel::validate_env_ready_path(ready_path)
        .map_err(|e| DaemonError::BadRequest(format!("READY_PROBE_FAILED: {e}")))?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, ENV_READY_PROBE_TIMEOUT)
        .map_err(|e| DaemonError::Store(format!("READY_PROBE_FAILED: connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(ENV_READY_PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(ENV_READY_PROBE_TIMEOUT));
    let req =
        format!("GET {ready_path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| DaemonError::Store(format!("READY_PROBE_FAILED: write failed: {e}")))?;
    let mut buf = Vec::with_capacity(512);
    let mut limited = stream.take(ENV_READY_PROBE_MAX_BYTES as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| DaemonError::Store(format!("READY_PROBE_FAILED: read failed: {e}")))?;
    let status_line = buf
        .split(|&b| b == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .unwrap_or("")
        .trim_end();
    let code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|tok| tok.parse::<u16>().ok())
        .ok_or_else(|| {
            DaemonError::Store("READY_PROBE_FAILED: missing HTTP status code".to_owned())
        })?;
    if (200..=299).contains(&code) {
        Ok(())
    } else {
        Err(DaemonError::Store(format!(
            "READY_PROBE_FAILED: non-2xx status {code} (redirects forbidden)"
        )))
    }
}

/// Maps a [`KernelError::WorkflowStepMoved`] into a structured JSON error message (`WORKFLOW_STEP_MOVED`).
pub fn format_step_fence_error(err: KernelError) -> DaemonError {
    match err {
        KernelError::WorkflowStepMoved {
            task_id,
            current_step_seq,
            current_step,
            current_state_blake3_hex,
        } => {
            let dto = StepFenceMovedDto {
                code: "WORKFLOW_STEP_MOVED".to_owned(),
                task_id,
                current_step_seq,
                current_step,
                current_state_blake3_hex,
            };
            let json = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".to_owned());
            DaemonError::BadRequest(format!("WORKFLOW_STEP_MOVED: {json}"))
        }
        other => DaemonError::Store(other.to_string()),
    }
}

fn predicate_matches(pred: &SilentCheckPredicate, event: &WakeupTriggerEvent) -> bool {
    match (pred, event) {
        (
            SilentCheckPredicate::FileDigestEquals {
                path_rel,
                blake3_hex,
            },
            WakeupTriggerEvent::FileDigestChanged {
                path_rel: ev_path,
                blake3_hex: ev_hex,
                ..
            },
        ) => path_rel == ev_path && blake3_hex == ev_hex,
        (
            SilentCheckPredicate::TaskStateIn {
                task_id_hex,
                states,
            },
            WakeupTriggerEvent::TaskStateChanged {
                task_id_hex: ev_tid,
                new_state,
                ..
            },
        ) => task_id_hex == ev_tid && states.iter().any(|s| s == new_state),
        _ => false,
    }
}

impl DaemonRuntime {
    /// Checks optional Step Fence expectations for a task update or worker completion request.
    pub fn enforce_step_fence(
        &self,
        task_id_str: &str,
        expected_step_seq: Option<u64>,
        expected_step: Option<&str>,
        expected_state_blake3: Option<&str>,
    ) -> Result<(), DaemonError> {
        if expected_step_seq.is_none() && expected_step.is_none() && expected_state_blake3.is_none()
        {
            return Ok(());
        }
        let Ok(task_uuid) = Uuid::parse_str(task_id_str.trim()) else {
            return Ok(());
        };
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        db.verify_step_fence(
            *task_uuid.as_bytes(),
            expected_step_seq,
            expected_step,
            expected_state_blake3,
        )
        .map_err(format_step_fence_error)
    }

    /// Flushes all pending in-memory wakeup skip updates to SQLite.
    pub fn flush_wakeup_skip_batch(&self, now_ns: i64) -> Result<usize, DaemonError> {
        let updates: Vec<WakeupSkipUpdate> = {
            let mut batch = self
                .workflow_parity
                .skip_batch
                .lock()
                .map_err(|_| DaemonError::Store("skip_batch lock poisoned".to_owned()))?;
            std::mem::take(&mut *batch).into_values().collect()
        };
        let flushed = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.flush_wakeup_skip_batch(&updates)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if let Ok(mut last) = self.workflow_parity.last_skip_flush_ns.lock() {
            *last = now_ns;
        }
        Ok(flushed)
    }

    /// Evaluates enabled `wakeup_rules` for one trigger event (`0 Hz` idle), batching skips in memory.
    ///
    /// Returns the list of `(wakeup_id, decision_code)` outcomes observed.
    pub fn evaluate_wakeup_rules(
        &self,
        event: &WakeupTriggerEvent,
        now_ns: i64,
    ) -> Result<Vec<([u8; 16], String)>, DaemonError> {
        let workspace_id = match event {
            WakeupTriggerEvent::FileDigestChanged { workspace_id, .. }
            | WakeupTriggerEvent::TaskStateChanged { workspace_id, .. } => *workspace_id,
        };
        let rules = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_wakeup_rules(workspace_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let mut outcomes = Vec::new();
        let mut should_flush = false;
        for rule in rules {
            if !rule.enabled || rule.breaker_paused {
                continue;
            }
            let Ok(pred) = serde_json::from_str::<SilentCheckPredicate>(&rule.predicate_jcs) else {
                continue;
            };
            if !predicate_matches(&pred, event) {
                let mut batch = self
                    .workflow_parity
                    .skip_batch
                    .lock()
                    .map_err(|_| DaemonError::Store("skip_batch lock poisoned".to_owned()))?;
                let entry = batch.entry(rule.wakeup_id).or_insert(WakeupSkipUpdate {
                    wakeup_id: rule.wakeup_id,
                    last_eval_ns: now_ns,
                    last_decision_code: rule.last_decision_code.clone(),
                    consecutive_skips: rule.consecutive_skips,
                });
                let state_changed = entry.last_decision_code != "NoMatch";
                entry.last_eval_ns = now_ns;
                entry.last_decision_code = "NoMatch".to_owned();
                entry.consecutive_skips = entry.consecutive_skips.saturating_add(1);
                if state_changed {
                    should_flush = true;
                }
                outcomes.push((rule.wakeup_id, "NoMatch".to_owned()));
                continue;
            }
            let decision = {
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                let dec = db
                    .try_fire_wakeup_rule(rule.wakeup_id, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                if dec == "Fired" && rule.pass_count.saturating_add(1) >= 3 {
                    let _ = db.record_wakeup_breaker_pause(rule.wakeup_id, now_ns);
                }
                dec
            };
            if let Ok(mut batch) = self.workflow_parity.skip_batch.lock() {
                batch.remove(&rule.wakeup_id);
            }
            should_flush = true;
            outcomes.push((rule.wakeup_id, decision));
        }
        let elapsed_flush = self
            .workflow_parity
            .last_skip_flush_ns
            .lock()
            .map(|last| now_ns.saturating_sub(*last) >= WAKEUP_SKIP_FLUSH_INTERVAL_NS)
            .unwrap_or(false);
        if should_flush || elapsed_flush {
            let _ = self.flush_wakeup_skip_batch(now_ns)?;
        }
        Ok(outcomes)
    }

    /// Evaluates due `local_automations` for `UTC` and fixed `±HH:MM` offsets, pausing named IANA
    /// zones and enqueueing `Draft` ticks into `inbox_events` (`inv-3e`).
    pub fn tick_due_draft_schedules(
        &self,
        now_ns: i64,
    ) -> Result<DraftScheduleTickReport, DaemonError> {
        let autos = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_local_automations()
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let mut enqueued = Vec::new();
        let mut paused = Vec::new();
        let minute_bucket = (now_ns.max(0) / 60_000_000_000_i64) as u64;
        for rec in autos {
            if !rec.enabled {
                continue;
            }
            if let Some(tz) = rec.timezone.as_deref()
                && !tz.is_empty()
                && tz != "UTC"
                && !is_fixed_utc_offset_tz(tz)
            {
                paused.push((
                    rec.automation_id,
                    format!(
                        "unsupported named IANA timezone '{tz}' (only UTC and ±HH:MM supported in v0.1.0)"
                    ),
                ));
                continue;
            }
            let mut key = [0u8; 16];
            let hash = blake3::Hasher::new()
                .update(&rec.automation_id)
                .update(&minute_bucket.to_le_bytes())
                .finalize();
            key.copy_from_slice(&hash.as_bytes()[..16]);
            let inserted = {
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                db.enqueue_draft_cron_tick(
                    rec.automation_id,
                    key,
                    now_ns,
                    24 * 3600 * 1_000_000_000,
                )
                .map_err(|e| DaemonError::Store(e.to_string()))?
            };
            if inserted {
                enqueued.push(rec.automation_id);
            }
        }
        Ok(DraftScheduleTickReport { enqueued, paused })
    }

    pub(crate) fn handle_daemon_drain_reload(
        &self,
        body: &[u8],
        now_ns: i64,
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: DrainReloadReq = decode_json(body)?;
        let deadline_ms = if req.deadline_ms == 0 {
            DEFAULT_RELOAD_DEADLINE_MS
        } else {
            req.deadline_ms
        };
        if !(MIN_RELOAD_DEADLINE_MS..=MAX_RELOAD_DEADLINE_MS).contains(&deadline_ms) {
            return Err(DaemonError::BadRequest(format!(
                "deadline_ms must be in {MIN_RELOAD_DEADLINE_MS}..={MAX_RELOAD_DEADLINE_MS}"
            )));
        }
        if self
            .workflow_parity
            .reload_in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(DaemonError::BadRequest("RELOAD_IN_PROGRESS".to_owned()));
        }
        let outcome = (|| -> Result<DrainReloadResp, DaemonError> {
            let active_ptys = self.pty_mgr.list()?.len() as u32;
            let force_required = active_ptys > 0;
            if !req.dry_run && force_required && !req.force {
                return Err(DaemonError::BadRequest(
                    "ACTIVE_PTYS_REQUIRE_FORCE".to_owned(),
                ));
            }
            let reload_gen = if req.dry_run {
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                db.read_reload_gen()
                    .map_err(|e| DaemonError::Store(e.to_string()))?
            } else {
                let _ = self.flush_wakeup_skip_batch(now_ns)?;
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                db.increment_reload_gen()
                    .map_err(|e| DaemonError::Store(e.to_string()))?
            };
            let resumable_leases = self
                .workflow_parity
                .running_envs
                .lock()
                .map(|m| m.len() as u32)
                .unwrap_or(0);
            Ok(DrainReloadResp {
                instance_id: self.config.state_dir.to_string_lossy().into_owned(),
                reload_gen,
                active_ptys,
                resumable_leases,
                force_required,
            })
        })();
        self.workflow_parity
            .reload_in_progress
            .store(false, Ordering::SeqCst);
        encode_json(&outcome?)
    }

    pub(crate) fn handle_wakeup_upsert(
        &self,
        body: &[u8],
        now_ns: i64,
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: WakeupUpsertReq = decode_json(body)?;
        let wakeup_id = match req.wakeup_id.as_deref() {
            Some(raw) if !raw.trim().is_empty() => parse_uuid_16(raw, "wakeup_id")?,
            _ => *Uuid::now_v7().as_bytes(),
        };
        let workspace_id = parse_uuid_16(&req.workspace_id, "workspace_id")?;
        let task_id = parse_uuid_16(&req.task_id, "task_id")?;
        let rec = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_wakeup_rule(
                wakeup_id,
                workspace_id,
                task_id,
                &req.trigger_kind,
                &req.predicate_jcs,
                req.max_fires,
                req.cooldown_secs,
                req.deadline_ns,
                req.enabled,
                req.human_confirmed_reset,
                now_ns,
            )
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?
        };
        encode_json(&wakeup_to_dto(rec))
    }

    pub(crate) fn handle_wakeup_list(&self, body: &[u8]) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: WakeupListReq = decode_json(body)?;
        let workspace_id = parse_uuid_16(&req.workspace_id, "workspace_id")?;
        let list: Vec<WakeupRuleDto> = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_wakeup_rules(workspace_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .into_iter()
                .map(wakeup_to_dto)
                .collect()
        };
        encode_json(&list)
    }

    pub(crate) fn handle_wakeup_delete(&self, body: &[u8]) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: WakeupDeleteReq = decode_json(body)?;
        let wakeup_id = parse_uuid_16(&req.wakeup_id, "wakeup_id")?;
        let deleted = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.delete_wakeup_rule(wakeup_id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if !deleted {
            return Err(DaemonError::BadRequest("NOT_FOUND".to_owned()));
        }
        encode_json(&EmptyOk {})
    }

    pub(crate) fn handle_wakeup_explain(
        &self,
        body: &[u8],
        now_ns: i64,
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: WakeupExplainReq = decode_json(body)?;
        let wakeup_id = parse_uuid_16(&req.wakeup_id, "wakeup_id")?;
        let snap = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.explain_wakeup_rule(wakeup_id, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let Some(s) = snap else {
            return Err(DaemonError::BadRequest("NOT_FOUND".to_owned()));
        };
        encode_json(&WakeupExplainDto {
            wakeup_id: req.wakeup_id,
            last_decision_code: s.last_decision_code,
            pass_count: s.pass_count,
            workspace_hour_fires: s.workspace_hour_fires,
            breaker_paused: s.breaker_paused,
        })
    }

    pub(crate) fn handle_autopilot_explain(
        &self,
        body: &[u8],
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: AutopilotExplainReq = decode_json(body)?;
        let aid = parse_uuid_16(&req.automation_id, "automation_id")?;
        let exp = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.explain_local_automation(aid)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let Some(info) = exp else {
            return Err(DaemonError::BadRequest("NOT_FOUND".to_owned()));
        };
        encode_json(&AutopilotExplainDto {
            automation_id: req.automation_id,
            timezone: info.timezone,
            last_scheduled_utc_ns: info.last_scheduled_utc_ns,
            max_usd_per_day_micro_usd: info.max_usd_per_day_micro_usd,
            draft_only: true,
            paused_reason: info.paused_reason,
        })
    }

    pub(crate) fn handle_env_control(
        &self,
        body: &[u8],
        now_ns: i64,
    ) -> Result<(Vec<u8>, bool), DaemonError> {
        let req: EnvControlReq = decode_json(body)?;
        let workspace_id = req.workspace_id.trim().to_owned();
        if workspace_id.is_empty() {
            return Err(DaemonError::BadRequest(
                "workspace_id cannot be empty".to_owned(),
            ));
        }
        match req.action {
            EnvAction::Approve => {
                let env_name = req
                    .env_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| DaemonError::BadRequest("env_name required".to_owned()))?;
                let digest = req
                    .manifest_blake3_hex
                    .as_deref()
                    .ok_or_else(|| {
                        DaemonError::BadRequest(
                            "manifest_blake3_hex must be 64 hex chars".to_owned(),
                        )
                    })
                    .and_then(|s| parse_hex_32(s, "manifest_blake3_hex"))?;
                let mut store = self
                    .workflow_parity
                    .trust_store
                    .lock()
                    .map_err(|_| DaemonError::Store("trust_store lock poisoned".to_owned()))?;
                store.approve_env(&workspace_id, env_name, digest);
                encode_json(&EnvControlResp {
                    workspace_id: workspace_id.clone(),
                    envs: vec![EnvInstanceDto {
                        env_name: env_name.to_owned(),
                        approved: true,
                        running: false,
                        ports: Vec::new(),
                        env_vars: Vec::new(),
                        owner_pid: None,
                    }],
                })
            }
            EnvAction::Start => {
                let env_name = req
                    .env_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| DaemonError::BadRequest("env_name required".to_owned()))?;
                let digest = req
                    .manifest_blake3_hex
                    .as_deref()
                    .ok_or_else(|| DaemonError::BadRequest("UNTRUSTED_MANIFEST".to_owned()))
                    .and_then(|s| {
                        parse_hex_32(s, "manifest_blake3_hex")
                            .map_err(|_| DaemonError::BadRequest("UNTRUSTED_MANIFEST".to_owned()))
                    })?;
                let approved = self
                    .workflow_parity
                    .trust_store
                    .lock()
                    .map_err(|_| DaemonError::Store("trust_store lock poisoned".to_owned()))?
                    .is_env_approved(&workspace_id, env_name, &digest);
                if !approved {
                    return Err(DaemonError::BadRequest("UNTRUSTED_MANIFEST".to_owned()));
                }
                let policy_req = PolicyRequest {
                    principal_type: "User".to_owned(),
                    principal_id: "local-operator".to_owned(),
                    action: "StartTaskEnvironment".to_owned(),
                    resource_type: "Tool".to_owned(),
                    resource_id: env_name.to_owned(),
                    context: PolicyContext {
                        session_id: SessionId([0u8; 16]),
                        autonomy_mode: self.axes.autonomy,
                        sandbox_tier: self.axes.sandbox,
                        egress_tier: self.axes.egress,
                        agent_mode: AgentMode::Build,
                        tainted_by_untrusted_read: false,
                        action_consumes_tainted_input: false,
                        target_is_pinned_llm_provider: false,
                        source_trust_rank: TrustRank::OperatorSigned,
                        action_risk: ActionRisk::LocalStateWrite,
                        human_approved: true,
                        hardware_biometric_verified: false,
                        voice_confirmed: false,
                        has_verified_tier3_override: false,
                        pinned_allowlist_match: false,
                        room_shared: false,
                        scrubbed_clean: true,
                        surface_kind: SurfaceKind::DesktopGui,
                        peer_role: "Operator".to_owned(),
                        peer_verified: true,
                        peer_revoked: false,
                        target_url_scheme: None,
                        target_url_host: None,
                        target_url_path: None,
                        expected_source_digest: None,
                        declassification: None,
                    },
                };
                let decision = self
                    .policy
                    .read()
                    .map_err(|_| DaemonError::Policy("policy lock poisoned".to_owned()))?
                    .evaluate_start_task_environment(
                        &policy_req,
                        &TaskEnvPolicyContext {
                            env_host_is_loopback: true,
                        },
                        now_ns,
                    )
                    .map_err(|e| DaemonError::Policy(e.to_string()))?;
                if matches!(decision.verdict, PolicyVerdict::Forbid { .. }) {
                    return Err(DaemonError::Policy(decision.deny_reason.unwrap_or_else(
                        || "StartTaskEnvironment denied by policy".to_owned(),
                    )));
                }
                let wt_key = format!("env:{workspace_id}:{env_name}");
                let pid = std::process::id();
                let leases = {
                    let db = self
                        .kernel_db
                        .lock()
                        .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                    db.allocate_block(&wt_key, env_name, 1, pid, 3600, now_ns)
                        .map_err(|e| DaemonError::Store(e.to_string()))?
                };
                let ports: Vec<u16> = leases.iter().map(|l| l.port).collect();
                let env_vars: Vec<String> = leases.iter().map(|l| l.env_var.clone()).collect();
                let instance = RunningEnvInstance {
                    workspace_id: workspace_id.clone(),
                    env_name: env_name.to_owned(),
                    ports: ports.clone(),
                    env_vars: env_vars.clone(),
                    owner_pid: pid,
                };
                if let Ok(mut running) = self.workflow_parity.running_envs.lock() {
                    running.insert((workspace_id.clone(), env_name.to_owned()), instance);
                }
                encode_json(&EnvControlResp {
                    workspace_id,
                    envs: vec![EnvInstanceDto {
                        env_name: env_name.to_owned(),
                        approved: true,
                        running: true,
                        ports,
                        env_vars,
                        owner_pid: Some(pid),
                    }],
                })
            }
            EnvAction::Stop => {
                let env_name = req
                    .env_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| DaemonError::BadRequest("env_name required".to_owned()))?;
                let wt_key = format!("env:{workspace_id}:{env_name}");
                {
                    let db = self
                        .kernel_db
                        .lock()
                        .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                    let _ = db
                        .release_worktree(&wt_key, now_ns)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
                if let Ok(mut running) = self.workflow_parity.running_envs.lock() {
                    running.remove(&(workspace_id.clone(), env_name.to_owned()));
                }
                encode_json(&EnvControlResp {
                    workspace_id,
                    envs: vec![EnvInstanceDto {
                        env_name: env_name.to_owned(),
                        approved: true,
                        running: false,
                        ports: Vec::new(),
                        env_vars: Vec::new(),
                        owner_pid: None,
                    }],
                })
            }
            EnvAction::List => {
                let envs = self
                    .workflow_parity
                    .running_envs
                    .lock()
                    .map_err(|_| DaemonError::Store("running_envs lock poisoned".to_owned()))?
                    .values()
                    .filter(|e| e.workspace_id == workspace_id)
                    .map(|e| EnvInstanceDto {
                        env_name: e.env_name.clone(),
                        approved: true,
                        running: true,
                        ports: e.ports.clone(),
                        env_vars: e.env_vars.clone(),
                        owner_pid: Some(e.owner_pid),
                    })
                    .collect();
                encode_json(&EnvControlResp { workspace_id, envs })
            }
        }
    }
}
