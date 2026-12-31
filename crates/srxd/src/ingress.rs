//! Daemon RPC handlers for `EXT_CAP_EDGE_INGRESS_V1` (`0x0148..=0x0151`, `ADR-0046`).
//!
//! Runs strictly inside `L0` (`srxd`) with zero HTTP, TLS, NATS, SQL driver, `srx-bots`, or
//! `srx-agent` link dependencies.

use crate::{DaemonError, DaemonRuntime};
use rusqlite::{Connection, OptionalExtension, params};
use srx_kernel::{
    AuditCategory, AuditOutboxEntry, LinearSecretMatcher, OutboxSeq,
    SCHEDULED_GRANT_EXT_SCHEMA_VER, ScheduledGrantEventKind, ScheduledGrantReceiptExtV1,
    ScheduledGrantV1, SignedScheduledGrantV1, builtin_managed_cli_descriptors,
    derive_scheduled_grant_id,
};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, PolicyContext, PolicyRequest, PolicyVerdict,
    ScheduledGrantPolicyContext, SessionId, SurfaceKind, TrustRank,
};
use srx_proto::{
    CliCatalogEntryDto, CliCatalogStatusReq, EXT_CAP_EDGE_INGRESS_V1, EdgeAuthScheme,
    EdgeEndpointDeleteReq, EdgeEndpointDto, EdgeEndpointListReq, EdgeEndpointUpsertReq, EgressTier,
    EmptyOk, GrantExplainDto, GrantExplainReq, GrantListReq, GrantMintReq, GrantReserveReq,
    GrantReserveResp, GrantRevokeReq, GrantSettleReq, MAX_EDGE_ENDPOINT_BODY_BYTES,
    MAX_EDGE_REPLAY_WINDOW_SECS, MIN_EDGE_ENDPOINT_BODY_BYTES, MIN_EDGE_REPLAY_WINDOW_SECS,
    ScheduledGrantDto, SocketPlane, is_invisible_or_control, rpc_kind,
};
use srx_sandbox::BinLockStore;
use srx_store::{ScheduledGrantRow, open_db_nofollow, prepare_db_and_sidecars_0600};
use srx_sys::{OsClock, SystemClock};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use uuid::Uuid;

const ALLOWED_PROVIDERS: [&str; 9] = [
    "srx", "github", "slack", "stripe", "linear", "jira", "ci", "sentry", "datadog",
];

const BOTS_V3_INIT_DDL: &str = r#"
CREATE TABLE bot_edge_endpoints (
    endpoint_id      BLOB PRIMARY KEY CHECK (length(endpoint_id) = 16),
    provider         TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    auth_scheme      TEXT NOT NULL CHECK (auth_scheme IN ('hmac_sha256','ed25519')),
    key_ref          TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    enabled          INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    max_body_bytes   INTEGER NOT NULL CHECK (max_body_bytes BETWEEN 1024 AND 983040),
    replay_window_s  INTEGER NOT NULL CHECK (replay_window_s BETWEEN 60 AND 86400),
    created_ns       INTEGER NOT NULL,
    updated_ns       INTEGER NOT NULL
) STRICT;

CREATE TABLE bot_grant_consumption (
    delivery_key     TEXT NOT NULL,
    provider         TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    grant_id         BLOB NOT NULL CHECK (length(grant_id) = 16),
    spent_micro_usd  INTEGER NOT NULL CHECK (spent_micro_usd >= 0),
    consumed_ns      INTEGER NOT NULL,
    PRIMARY KEY (provider, delivery_key)
) STRICT;

CREATE INDEX idx_bot_edge_endpoints_provider ON bot_edge_endpoints (provider, enabled);
CREATE INDEX idx_bot_grant_consumption_grant ON bot_grant_consumption (grant_id);
"#;

const BOTS_V4_ADDITIVE_DDL: &str = r#"
CREATE TABLE bot_trigger_rules (
    rule_id               TEXT PRIMARY KEY CHECK (length(rule_id) BETWEEN 1 AND 128),
    profile_slug          TEXT NOT NULL CHECK (length(profile_slug) BETWEEN 1 AND 64),
    provider              TEXT NOT NULL CHECK (provider IN ('srx','github','slack','stripe','linear','jira','ci','sentry','datadog')),
    author_trust_rank     INTEGER NOT NULL CHECK (author_trust_rank >= 3),
    author_pubkey         BLOB NOT NULL CHECK (length(author_pubkey) = 32),
    author_signature      BLOB NOT NULL CHECK (length(author_signature) = 64),
    allowed_events_json   TEXT NOT NULL,
    allowed_senders_json  TEXT NOT NULL,
    action_template_id    TEXT NOT NULL CHECK (length(action_template_id) BETWEEN 1 AND 128),
    max_fires_per_hour    INTEGER NOT NULL CHECK (max_fires_per_hour BETWEEN 1 AND 1000),
    spend_cap_micro_usd   INTEGER NOT NULL CHECK (spend_cap_micro_usd >= 1),
    created_ns            INTEGER NOT NULL
) STRICT;

ALTER TABLE bot_edge_endpoints ADD COLUMN profile_slug TEXT NOT NULL DEFAULT 'default';
ALTER TABLE bot_edge_endpoints ADD COLUMN route_slug TEXT NOT NULL DEFAULT 'default';
ALTER TABLE bot_edge_endpoints ADD COLUMN ed25519_pubkey BLOB NULL CHECK (ed25519_pubkey IS NULL OR length(ed25519_pubkey) = 32);
ALTER TABLE bot_edge_endpoints ADD COLUMN grant_id BLOB NULL CHECK (grant_id IS NULL OR length(grant_id) = 16);
ALTER TABLE bot_edge_endpoints ADD COLUMN max_future_skew_s INTEGER NOT NULL DEFAULT 60 CHECK (max_future_skew_s BETWEEN 0 AND 300);

CREATE INDEX idx_bot_edge_endpoints_active ON bot_edge_endpoints (provider, route_slug, enabled);
"#;

/// Verifies that the peer negotiated [`EXT_CAP_EDGE_INGRESS_V1`] inside `EXT_TAG_CAP_EXT_V2`.
pub fn require_edge_ingress_cap(negotiated_caps: &[String]) -> Result<(), DaemonError> {
    if negotiated_caps
        .iter()
        .any(|tok| tok == EXT_CAP_EDGE_INGRESS_V1)
    {
        return Ok(());
    }
    Err(DaemonError::BadRequest(format!(
        "peer omitted required capability token '{EXT_CAP_EDGE_INGRESS_V1}'"
    )))
}

fn hex_id16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn now_ns() -> i64 {
    SystemClock.now_ns()
}

fn row_to_dto(row: ScheduledGrantRow) -> ScheduledGrantDto {
    ScheduledGrantDto {
        grant_id: row.grant_id,
        automation_id: row.automation_id,
        workspace_id: row.workspace_id,
        dep_class: row.dep_class,
        repo_head_oid: row.repo_head_oid,
        allow_head_drift: row.allow_head_drift,
        prompt_blake3: row.prompt_blake3,
        allowed_tools_blake3: row.allowed_tools_blake3,
        issuer_pubkey: row.issuer_pubkey,
        signature: row.signature,
        revocation_epoch: row.revocation_epoch,
        revoked_ns: row.revoked_ns,
        max_runs: row.max_runs,
        runs_used: row.runs_used,
        max_usd_per_day_micro_usd: row.max_usd_per_day_micro_usd,
        max_usd_total_micro_usd: row.max_usd_total_micro_usd,
        spent_micro_usd: row.spent_micro_usd,
        sandbox_tier: row.sandbox_tier,
        egress_tier: row.egress_tier,
        not_before_ns: row.not_before_ns,
        expires_ns: row.expires_ns,
        created_ns: row.created_ns,
    }
}

fn validate_clean_field(label: &str, value: &str, max_bytes: usize) -> Result<(), DaemonError> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > max_bytes
        || value.chars().any(is_invisible_or_control)
    {
        return Err(DaemonError::BadRequest(format!(
            "INVALID_RULE: {label} must be 1..={max_bytes} trimmed bytes without control or invisible chars"
        )));
    }
    if !LinearSecretMatcher::new()
        .find_matches(value.as_bytes())
        .is_empty()
    {
        return Err(DaemonError::BadRequest(format!(
            "INVALID_RULE: {label} contains potential secret material"
        )));
    }
    Ok(())
}

fn open_default_bots_db(state_dir: &std::path::Path) -> Result<Connection, DaemonError> {
    let dir: PathBuf = state_dir.join("bots").join("default");
    std::fs::create_dir_all(&dir)
        .map_err(|e| DaemonError::Io(format!("mkdir {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| DaemonError::Io(format!("chmod {}: {e}", dir.display())))?;
    }
    let db_path = dir.join("srx-bots.db");
    prepare_db_and_sidecars_0600(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
    let conn = open_db_nofollow(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;\n\
         PRAGMA busy_timeout = 5000;\n\
         PRAGMA temp_store = MEMORY;\n\
         PRAGMA mmap_size = 0;\n\
         PRAGMA trusted_schema = OFF;\n\
         PRAGMA synchronous = FULL;",
    )
    .map_err(|e| DaemonError::Store(format!("configure srx-bots.db pragmas: {e}")))?;
    let ver: i64 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .map_err(|e| DaemonError::Store(format!("read srx-bots.db user_version: {e}")))?;
    match ver {
        0 => {
            conn.execute_batch(&format!(
                "{BOTS_V3_INIT_DDL}\n{BOTS_V4_ADDITIVE_DDL}\nPRAGMA user_version = 4;"
            ))
            .map_err(|e| DaemonError::Store(format!("init srx-bots.db v4 tables: {e}")))?;
        }
        2 => {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;\n{BOTS_V3_INIT_DDL}\n{BOTS_V4_ADDITIVE_DDL}\nPRAGMA user_version = 4;\nCOMMIT;"
            ))
            .map_err(|e| DaemonError::Store(format!("migrate srx-bots.db v2->v4: {e}")))?;
        }
        3 => {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;\n{BOTS_V4_ADDITIVE_DDL}\nPRAGMA user_version = 4;\nCOMMIT;"
            ))
            .map_err(|e| DaemonError::Store(format!("migrate srx-bots.db v3->v4: {e}")))?;
        }
        4 => {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'bot_edge_endpoints'",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| DaemonError::Store(format!("check bot_edge_endpoints: {e}")))?;
            if count != 1 {
                return Err(DaemonError::Store(
                    "srx-bots.db v4 missing bot_edge_endpoints table".to_owned(),
                ));
            }
        }
        other => {
            return Err(DaemonError::Store(format!(
                "unsupported srx-bots.db schema version {other}"
            )));
        }
    }
    Ok(conn)
}

fn read_endpoint_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EdgeEndpointDto> {
    let id_vec: Vec<u8> = row.get(0)?;
    let endpoint_id: [u8; 16] = id_vec.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "endpoint_id".to_owned(), rusqlite::types::Type::Blob)
    })?;
    let scheme_raw: String = row.get(2)?;
    let auth_scheme = EdgeAuthScheme::parse_str(&scheme_raw).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(2, "auth_scheme".to_owned(), rusqlite::types::Type::Text)
    })?;
    let enabled_i64: i64 = row.get(5)?;
    let max_body_i64: i64 = row.get(6)?;
    let max_body_bytes = u32::try_from(max_body_i64).map_err(|_| {
        rusqlite::Error::InvalidColumnType(
            6,
            "max_body_bytes".to_owned(),
            rusqlite::types::Type::Integer,
        )
    })?;
    Ok(EdgeEndpointDto {
        endpoint_id,
        provider: row.get(1)?,
        auth_scheme,
        key_ref: row.get(3)?,
        rule_id: row.get(4)?,
        enabled: enabled_i64 != 0,
        max_body_bytes,
        replay_window_s: row.get(7)?,
        created_ns: row.get(8)?,
        updated_ns: row.get(9)?,
    })
}

impl DaemonRuntime {
    fn append_grant_audit(
        &self,
        actor: &str,
        ext: ScheduledGrantReceiptExtV1,
        created_ns: i64,
    ) -> Result<(), DaemonError> {
        let ext_jcs = ext
            .merge_into_ext_jcs("{}")
            .map_err(|e| DaemonError::BadRequest(format!("INVALID_GRANT_BOUNDS: {e}")))?;
        let seq = self.next_audit_seq.fetch_add(1, Ordering::Relaxed);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: actor.to_owned(),
            payload_jcs: r#"{"action":"ScheduledGrant"}"#.to_owned(),
            created_ns,
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit_db lock poisoned".to_owned()))?;
        audit
            .append_event_with_ext(&entry, &ext_jcs)
            .map_err(|e| DaemonError::Store(format!("append grant audit event: {e}")))?;
        Ok(())
    }

    fn append_grant_row_audit(
        &self,
        actor: &str,
        event_kind: ScheduledGrantEventKind,
        row: &ScheduledGrantRow,
        reason: Option<String>,
        created_ns: i64,
    ) -> Result<(), DaemonError> {
        self.append_grant_audit(
            actor,
            ScheduledGrantReceiptExtV1 {
                schema_ver: SCHEDULED_GRANT_EXT_SCHEMA_VER,
                event_kind,
                grant_id_hex: hex_id16(&row.grant_id),
                automation_id_hex: hex_id16(&row.automation_id),
                revocation_epoch: row.revocation_epoch,
                runs_used: row.runs_used,
                spent_micro_usd: row.spent_micro_usd,
                reason,
            },
            created_ns,
        )
    }

    fn eval_scheduled_grant_policy(
        &self,
        row: &ScheduledGrantRow,
        in_window: bool,
        revoked: bool,
        budget_ok: bool,
        airgap_safe: bool,
        ts: i64,
    ) -> Result<PolicyVerdict, DaemonError> {
        let policy_ctx = ScheduledGrantPolicyContext {
            valid: in_window,
            revoked,
            budget_ok,
            airgap_safe,
        };
        let policy_req = PolicyRequest {
            principal_type: "Worker".to_owned(),
            principal_id: "ScheduledGrantRunner".to_owned(),
            action: "ExecuteScheduledAutomation".to_owned(),
            resource_type: "Repo".to_owned(),
            resource_id: hex_id16(&row.workspace_id),
            context: PolicyContext {
                session_id: SessionId(row.grant_id),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: row.sandbox_tier,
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
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: SurfaceKind::Cli,
                peer_role: String::new(),
                peer_verified: false,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let guard = self
            .policy
            .read()
            .map_err(|_| DaemonError::Policy("policy lock poisoned".to_owned()))?;
        let decision = guard
            .evaluate_with_scheduled_grant_attrs(&policy_req, &policy_ctx, ts)
            .map_err(|e| DaemonError::Policy(format!("grant policy eval failed: {e}")))?;
        Ok(decision.verdict)
    }

    /// Handles `CMD_GRANT_MINT` (`0x0148`, `Lane::Serial`).
    pub fn handle_grant_mint(
        &self,
        plane: SocketPlane,
        req: &GrantMintReq,
    ) -> Result<ScheduledGrantDto, DaemonError> {
        if plane == SocketPlane::Worker {
            return Err(DaemonError::Policy(
                "BIOMETRIC_REQUIRED: worker plane cannot mint scheduled grants".to_owned(),
            ));
        }
        let ts = now_ns();
        let grant_id = req.grant_id.unwrap_or_else(|| {
            derive_scheduled_grant_id(
                &req.automation_id,
                &req.workspace_id,
                &req.prompt_blake3,
                &req.allowed_tools_blake3,
                req.not_before_ns,
                req.expires_ns,
                &req.issuer_pubkey,
            )
        });
        let signed = SignedScheduledGrantV1 {
            grant: ScheduledGrantV1 {
                grant_id,
                automation_id: req.automation_id,
                workspace_id: req.workspace_id,
                grant_kind: srx_proto::ScheduledGrantKind::Timer,
                dep_class: req.dep_class,
                issuer_key_id: req.issuer_key_id.clone(),
                revocation_epoch: 0,
                repo_root_blake3: [0u8; 32],
                repo_head_oid: req.repo_head_oid.clone(),
                scoped_paths_blake3: [0u8; 32],
                allow_head_drift: req.allow_head_drift,
                prompt_blake3: req.prompt_blake3,
                allowed_tools_blake3: req.allowed_tools_blake3,
                allowed_endpoint_ids: Vec::new(),
                model_allowlist: Vec::new(),
                max_action_risk: 0,
                max_runs: req.max_runs,
                max_usd_per_day_micro_usd: req.max_usd_per_day_micro_usd,
                max_usd_total_micro_usd: req.max_usd_total_micro_usd,
                sandbox_tier: req.sandbox_tier,
                egress_tier: req.egress_tier,
                not_before_ns: req.not_before_ns,
                expires_ns: req.expires_ns,
            },
            issuer_pubkey: req.issuer_pubkey,
            signature: req.signature.clone(),
        };
        signed
            .verify(&req.issuer_pubkey, ts)
            .map_err(|e| DaemonError::BadRequest(format!("INVALID_GRANT_BOUNDS: {e}")))?;
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.insert_scheduled_grant(&signed, ts)
                .map_err(|e| DaemonError::Store(format!("persist scheduled_grant: {e}")))?;
            db.get_scheduled_grant(grant_id)
                .map_err(|e| DaemonError::Store(format!("read scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::Store("inserted grant missing".to_owned()))?
        };
        self.append_grant_row_audit("operator", ScheduledGrantEventKind::Mint, &row, None, ts)?;
        Ok(row_to_dto(row))
    }

    /// Handles `CMD_GRANT_LIST` (`0x0149`, `Lane::Serial`).
    pub fn handle_grant_list(
        &self,
        req: &GrantListReq,
    ) -> Result<Vec<ScheduledGrantDto>, DaemonError> {
        let limit = usize::try_from(req.limit).unwrap_or(srx_proto::MAX_EDGE_INGRESS_LIST);
        let db = self
            .kernel_db
            .lock()
            .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
        let rows = db
            .list_scheduled_grants(req.automation_id, req.include_revoked, limit)
            .map_err(|e| DaemonError::Store(format!("list scheduled_grants: {e}")))?;
        Ok(rows.into_iter().map(row_to_dto).collect())
    }

    /// Handles `CMD_GRANT_REVOKE` (`0x014A`, `Lane::Serial`).
    pub fn handle_grant_revoke(
        &self,
        plane: SocketPlane,
        req: &GrantRevokeReq,
    ) -> Result<EmptyOk, DaemonError> {
        if let Some(workspace_id) = req.revoke_all_for_workspace {
            if plane != SocketPlane::Admin {
                return Err(DaemonError::Policy(
                    "BIOMETRIC_REQUIRED: workspace grant revocation requires admin plane"
                        .to_owned(),
                ));
            }
            let reason = if let Some(ref raw) = req.reason {
                validate_clean_field("reason", raw, 256)?;
                Some(raw.clone())
            } else {
                None
            };
            let ts = now_ns();
            let (new_epoch, _revoked_count) = {
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                db.revoke_all_workspace_grants(workspace_id, ts)
                    .map_err(|e| DaemonError::Store(format!("revoke_all_workspace_grants: {e}")))?
            };
            self.append_grant_audit(
                "operator",
                ScheduledGrantReceiptExtV1 {
                    schema_ver: SCHEDULED_GRANT_EXT_SCHEMA_VER,
                    event_kind: ScheduledGrantEventKind::RevokeAll,
                    grant_id_hex: hex_id16(&workspace_id),
                    automation_id_hex: hex_id16(&[0u8; 16]),
                    revocation_epoch: new_epoch,
                    runs_used: 0,
                    spent_micro_usd: 0,
                    reason,
                },
                ts,
            )?;
            return Ok(EmptyOk {});
        }
        if plane == SocketPlane::Worker {
            return Err(DaemonError::Policy(
                "BIOMETRIC_REQUIRED: worker plane cannot revoke scheduled grants".to_owned(),
            ));
        }
        let reason = if let Some(ref raw) = req.reason {
            validate_clean_field("reason", raw, 256)?;
            Some(raw.clone())
        } else {
            None
        };
        let ts = now_ns();
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let existing = db
                .get_scheduled_grant(req.grant_id)
                .map_err(|e| DaemonError::Store(format!("lookup scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::BadRequest("NOT_FOUND".to_owned()))?;
            if existing.revoked_ns.is_some() {
                return Err(DaemonError::BadRequest("ALREADY_REVOKED".to_owned()));
            }
            let revoked = db
                .revoke_scheduled_grant(req.grant_id, ts)
                .map_err(|e| DaemonError::Store(format!("revoke scheduled_grant: {e}")))?;
            if !revoked {
                return Err(DaemonError::BadRequest("ALREADY_REVOKED".to_owned()));
            }
            db.get_scheduled_grant(req.grant_id)
                .map_err(|e| DaemonError::Store(format!("reload scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::Store("revoked grant missing".to_owned()))?
        };
        self.append_grant_row_audit(
            "operator",
            ScheduledGrantEventKind::Revoke,
            &row,
            reason,
            ts,
        )?;
        Ok(EmptyOk {})
    }

    /// Handles `CMD_GRANT_RESERVE` (`0x0150`, `Lane::Serial`).
    ///
    /// Uses the daemon's authoritative host clock and never accepts caller-supplied timestamps.
    pub fn handle_grant_reserve(
        &self,
        plane: SocketPlane,
        req: &GrantReserveReq,
    ) -> Result<GrantReserveResp, DaemonError> {
        if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
            return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_GRANT_RESERVE));
        }
        let ts = now_ns();
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_scheduled_grant(req.grant_id)
                .map_err(|e| DaemonError::Store(format!("lookup scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::BadRequest("NOT_FOUND".to_owned()))?
        };
        let revoked = row.revoked_ns.is_some();
        let in_window = ts >= row.not_before_ns && ts < row.expires_ns;
        let remaining_runs = row.max_runs.saturating_sub(row.runs_used);
        let remaining_total = row
            .max_usd_total_micro_usd
            .saturating_sub(row.spent_micro_usd);
        let budget_ok = remaining_runs > 0 && remaining_total >= req.reserve_micro_usd;
        let airgap_safe = row.egress_tier == EgressTier::AirgapLocal;
        let verdict =
            self.eval_scheduled_grant_policy(&row, in_window, revoked, budget_ok, airgap_safe, ts)?;
        if let PolicyVerdict::Forbid { rule_id } = verdict {
            return Err(DaemonError::Policy(format!("GRANT_DENIED: {rule_id}")));
        }
        if verdict != PolicyVerdict::Permit {
            return Err(DaemonError::Policy("GRANT_DENIED".to_owned()));
        }
        let (outcome, updated) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let out = db
                .reserve_scheduled_grant(req.grant_id, &req.request_id, req.reserve_micro_usd, ts)
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
            let row_after = db
                .get_scheduled_grant(req.grant_id)
                .map_err(|e| DaemonError::Store(format!("reload scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::Store("reserved grant missing".to_owned()))?;
            (out, row_after)
        };
        self.append_grant_row_audit(
            "ScheduledGrantRunner",
            ScheduledGrantEventKind::Reserve,
            &updated,
            None,
            ts,
        )?;
        Ok(GrantReserveResp {
            leg_id: outcome.leg_id,
            granted: outcome.granted,
            runs_used: outcome.runs_used,
            day_utc: outcome.day_utc,
            revocation_epoch: outcome.revocation_epoch,
        })
    }

    /// Handles `CMD_GRANT_SETTLE` (`0x0151`, `Lane::Serial`).
    pub fn handle_grant_settle(
        &self,
        plane: SocketPlane,
        req: &GrantSettleReq,
    ) -> Result<EmptyOk, DaemonError> {
        if !matches!(plane, SocketPlane::Worker | SocketPlane::Admin) {
            return Err(DaemonError::UnauthorizedPlane(rpc_kind::CMD_GRANT_SETTLE));
        }
        let ts = now_ns();
        let updated = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let grant_id = db
                .grant_id_for_leg(&req.leg_id)
                .map_err(|e| DaemonError::Store(format!("lookup grant leg: {e}")))?
                .ok_or_else(|| DaemonError::BadRequest("NOT_FOUND".to_owned()))?;
            db.settle_scheduled_grant(&req.leg_id, req.actual_micro_usd, req.release, ts)
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
            db.get_scheduled_grant(grant_id)
                .map_err(|e| DaemonError::Store(format!("reload scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::Store("settled grant missing".to_owned()))?
        };
        let kind = if req.release {
            ScheduledGrantEventKind::Release
        } else {
            ScheduledGrantEventKind::Settle
        };
        self.append_grant_row_audit("ScheduledGrantRunner", kind, &updated, None, ts)?;
        Ok(EmptyOk {})
    }

    /// Handles `CMD_GRANT_EXPLAIN` (`0x014B`, `Lane::Serial`).
    pub fn handle_grant_explain(
        &self,
        req: &GrantExplainReq,
    ) -> Result<GrantExplainDto, DaemonError> {
        let ts = now_ns();
        let row = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.get_scheduled_grant(req.grant_id)
                .map_err(|e| DaemonError::Store(format!("lookup scheduled_grant: {e}")))?
                .ok_or_else(|| DaemonError::BadRequest("NOT_FOUND".to_owned()))?
        };
        let remaining_runs = row.max_runs.saturating_sub(row.runs_used);
        let remaining_total_micro_usd = row
            .max_usd_total_micro_usd
            .saturating_sub(row.spent_micro_usd);
        let revoked = row.revoked_ns.is_some();
        let in_window = ts >= row.not_before_ns && ts < row.expires_ns;
        let budget_ok = remaining_runs > 0 && remaining_total_micro_usd > 0;
        let airgap_safe = row.egress_tier == EgressTier::AirgapLocal;

        let mut deny_reasons = Vec::new();
        if revoked {
            deny_reasons.push("revoked".to_owned());
        }
        if !in_window {
            deny_reasons.push("outside_validity_window".to_owned());
        }
        if !budget_ok {
            deny_reasons.push("budget_or_runs_exhausted".to_owned());
        }

        let verdict =
            self.eval_scheduled_grant_policy(&row, in_window, revoked, budget_ok, airgap_safe, ts)?;
        let active = if let PolicyVerdict::Forbid { rule_id } = verdict {
            deny_reasons.push(rule_id);
            false
        } else {
            verdict == PolicyVerdict::Permit && deny_reasons.is_empty()
        };
        Ok(GrantExplainDto {
            grant: row_to_dto(row),
            active,
            remaining_runs,
            remaining_total_micro_usd,
            head_drift_blocked: false,
            deny_reasons,
        })
    }

    /// Handles `CMD_EDGE_ENDPOINT_UPSERT` (`0x014C`, `Lane::Serial`).
    pub fn handle_edge_endpoint_upsert(
        &self,
        req: &EdgeEndpointUpsertReq,
    ) -> Result<EdgeEndpointDto, DaemonError> {
        if req.endpoint_id == [0u8; 16] {
            return Err(DaemonError::BadRequest(
                "INVALID_RULE: endpoint_id must not be all-zero".to_owned(),
            ));
        }
        if !ALLOWED_PROVIDERS.contains(&req.provider.as_str()) {
            return Err(DaemonError::BadRequest(format!(
                "INVALID_RULE: unsupported provider '{}'",
                req.provider
            )));
        }
        validate_clean_field("key_ref", &req.key_ref, 256)?;
        validate_clean_field("rule_id", &req.rule_id, 128)?;
        if !(MIN_EDGE_ENDPOINT_BODY_BYTES..=MAX_EDGE_ENDPOINT_BODY_BYTES)
            .contains(&req.max_body_bytes)
        {
            return Err(DaemonError::BadRequest(
                "INVALID_RULE: max_body_bytes out of bounds".to_owned(),
            ));
        }
        if !(MIN_EDGE_REPLAY_WINDOW_SECS..=MAX_EDGE_REPLAY_WINDOW_SECS)
            .contains(&req.replay_window_s)
        {
            return Err(DaemonError::BadRequest(
                "INVALID_RULE: replay_window_s out of bounds".to_owned(),
            ));
        }
        let ts = now_ns();
        let conn = open_default_bots_db(&self.config.state_dir)?;
        conn.execute(
            "INSERT INTO bot_edge_endpoints (
                endpoint_id, provider, auth_scheme, key_ref, rule_id,
                enabled, max_body_bytes, replay_window_s, created_ns, updated_ns
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(endpoint_id) DO UPDATE SET
                provider = excluded.provider,
                auth_scheme = excluded.auth_scheme,
                key_ref = excluded.key_ref,
                rule_id = excluded.rule_id,
                enabled = excluded.enabled,
                max_body_bytes = excluded.max_body_bytes,
                replay_window_s = excluded.replay_window_s,
                updated_ns = excluded.updated_ns",
            params![
                req.endpoint_id.as_slice(),
                req.provider,
                req.auth_scheme.as_str(),
                req.key_ref,
                req.rule_id,
                i64::from(req.enabled),
                i64::from(req.max_body_bytes),
                req.replay_window_s,
                ts,
                ts,
            ],
        )
        .map_err(|e| DaemonError::Store(format!("upsert bot_edge_endpoint: {e}")))?;
        let dto = conn
            .query_row(
                "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                        max_body_bytes, replay_window_s, created_ns, updated_ns
                 FROM bot_edge_endpoints WHERE endpoint_id = ?1",
                params![req.endpoint_id.as_slice()],
                read_endpoint_row,
            )
            .optional()
            .map_err(|e| DaemonError::Store(format!("read bot_edge_endpoint: {e}")))?
            .ok_or_else(|| DaemonError::Store("upserted endpoint missing".to_owned()))?;
        Ok(dto)
    }

    /// Handles `CMD_EDGE_ENDPOINT_LIST` (`0x014D`, `Lane::Serial`).
    pub fn handle_edge_endpoint_list(
        &self,
        req: &EdgeEndpointListReq,
    ) -> Result<Vec<EdgeEndpointDto>, DaemonError> {
        if let Some(ref p) = req.provider
            && !ALLOWED_PROVIDERS.contains(&p.as_str())
        {
            return Err(DaemonError::BadRequest(format!(
                "INVALID_RULE: unsupported provider '{p}'"
            )));
        }
        let conn = open_default_bots_db(&self.config.state_dir)?;
        let mut out = Vec::new();
        match (req.provider.as_deref(), req.only_enabled) {
            (Some(p), true) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                max_body_bytes, replay_window_s, created_ns, updated_ns
                         FROM bot_edge_endpoints WHERE provider = ?1 AND enabled = 1
                         ORDER BY created_ns ASC",
                    )
                    .map_err(|e| DaemonError::Store(format!("prepare list endpoints: {e}")))?;
                let rows = stmt
                    .query_map(params![p], read_endpoint_row)
                    .map_err(|e| DaemonError::Store(format!("query list endpoints: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| DaemonError::Store(format!("read endpoint: {e}")))?);
                }
            }
            (Some(p), false) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                max_body_bytes, replay_window_s, created_ns, updated_ns
                         FROM bot_edge_endpoints WHERE provider = ?1
                         ORDER BY created_ns ASC",
                    )
                    .map_err(|e| DaemonError::Store(format!("prepare list endpoints: {e}")))?;
                let rows = stmt
                    .query_map(params![p], read_endpoint_row)
                    .map_err(|e| DaemonError::Store(format!("query list endpoints: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| DaemonError::Store(format!("read endpoint: {e}")))?);
                }
            }
            (None, true) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                max_body_bytes, replay_window_s, created_ns, updated_ns
                         FROM bot_edge_endpoints WHERE enabled = 1
                         ORDER BY created_ns ASC",
                    )
                    .map_err(|e| DaemonError::Store(format!("prepare list endpoints: {e}")))?;
                let rows = stmt
                    .query_map([], read_endpoint_row)
                    .map_err(|e| DaemonError::Store(format!("query list endpoints: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| DaemonError::Store(format!("read endpoint: {e}")))?);
                }
            }
            (None, false) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT endpoint_id, provider, auth_scheme, key_ref, rule_id, enabled,
                                max_body_bytes, replay_window_s, created_ns, updated_ns
                         FROM bot_edge_endpoints
                         ORDER BY created_ns ASC",
                    )
                    .map_err(|e| DaemonError::Store(format!("prepare list endpoints: {e}")))?;
                let rows = stmt
                    .query_map([], read_endpoint_row)
                    .map_err(|e| DaemonError::Store(format!("query list endpoints: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| DaemonError::Store(format!("read endpoint: {e}")))?);
                }
            }
        }
        Ok(out)
    }

    /// Handles `CMD_EDGE_ENDPOINT_DELETE` (`0x014E`, `Lane::Serial`).
    pub fn handle_edge_endpoint_delete(
        &self,
        req: &EdgeEndpointDeleteReq,
    ) -> Result<EmptyOk, DaemonError> {
        let conn = open_default_bots_db(&self.config.state_dir)?;
        let changed = conn
            .execute(
                "DELETE FROM bot_edge_endpoints WHERE endpoint_id = ?1",
                params![req.endpoint_id.as_slice()],
            )
            .map_err(|e| DaemonError::Store(format!("delete bot_edge_endpoint: {e}")))?;
        if changed == 0 {
            return Err(DaemonError::BadRequest("NOT_FOUND".to_owned()));
        }
        Ok(EmptyOk {})
    }

    /// Handles `CMD_CLI_CATALOG_STATUS` (`0x014F`, `Lane::Serial`).
    pub fn handle_cli_catalog_status(
        &self,
        req: &CliCatalogStatusReq,
    ) -> Result<Vec<CliCatalogEntryDto>, DaemonError> {
        let lock_path = self.config.state_dir.join("bin-locks.toml");
        let store = if lock_path.is_file() {
            Some(
                BinLockStore::load(&lock_path)
                    .map_err(|e| DaemonError::Store(format!("load bin-locks.toml: {e}")))?,
            )
        } else {
            None
        };
        let airgap_blocked = self.axes.egress == EgressTier::AirgapLocal;
        let out = builtin_managed_cli_descriptors()
            .iter()
            .filter(|desc| {
                if let Some(ref slug) = req.tool_slug
                    && desc.slug != slug.as_str()
                {
                    return false;
                }
                req.include_disabled
            })
            .map(|desc| {
                let pinned_sha256_hex = store
                    .as_ref()
                    .and_then(|s| s.entries().get(desc.slug))
                    .map(|b| b.sha256.clone());
                CliCatalogEntryDto {
                    slug: desc.slug.to_owned(),
                    display_name: desc.display_name.to_owned(),
                    interop_kind: desc.interop_kind.to_owned(),
                    enabled_by_opt_in: false,
                    installed_version: None,
                    pinned_sha256_hex,
                    witness_age_hours: None,
                    witness_age_ok: false,
                    crl_state: "UnboundLocal".to_owned(),
                    airgap_blocked,
                }
            })
            .collect();
        Ok(out)
    }
}
