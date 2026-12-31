//! Multi-principal Team Spaces daemon RPC handlers (`0x0DC0..=0x0DC7`, `ADR-0036`).
//!
//! Uses only `srx-proto`, `srx-policy`, `srx-kernel`, and `srx-store` (`L0`), keeping zero
//! `L0 -> L2` dependency on `srx-collab`.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::collab::spaces::{
    DetachedEpochHeader, MAX_SPACE_ID_BYTES, MergedSpaceState, SpaceDagNode, SpaceDagOp,
    merge_space_dag, verify_space_dag_node,
};
use srx_kernel::{AuditCategory, AuditOutboxEntry, OutboxSeq};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, EgressTier, PolicyContext, PolicyRequest, PolicyVerdict,
    SandboxTier, SpacePolicyContext, TrustRank,
};
use srx_proto::{
    MAX_SPACE_LIST_LIMIT, SessionId, SpaceApprovalEditConfirmReq, SpaceApprovalEditConfirmResp,
    SpaceCreateReq, SpaceDagAppendReq, SpaceDagAppendResp, SpaceDagSyncReq, SpaceDagSyncResp,
    SpaceListReq, SpaceListResp, SpaceMemberRemoveReq, SpaceRoleGrantReq, SpaceRotateEpochReq,
    SpaceSummaryDto, SurfaceKind,
};
use srx_store::SpacesStore;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_fixed<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], DaemonError> {
    let clean = raw.trim();
    if clean.len() != N * 2 {
        return Err(DaemonError::BadRequest(format!(
            "{label} must be {} hex chars",
            N * 2
        )));
    }
    let bytes = clean.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])
            .ok_or_else(|| DaemonError::BadRequest(format!("{label} contains invalid hex")))?;
        let lo = hex_nibble(bytes[i * 2 + 1])
            .ok_or_else(|| DaemonError::BadRequest(format!("{label} contains invalid hex")))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_space_slug(space_id: &str) -> Result<String, DaemonError> {
    if space_id.is_empty() || space_id.len() > MAX_SPACE_ID_BYTES {
        return Err(DaemonError::BadRequest(
            "space_id must be 1..=64 ASCII bytes".to_owned(),
        ));
    }
    if space_id
        .chars()
        .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err(DaemonError::BadRequest(
            "space_id contains control or invisible characters".to_owned(),
        ));
    }
    let bytes = space_id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err(DaemonError::BadRequest(
            "space_id must match [a-z0-9][a-z0-9_-]*".to_owned(),
        ));
    }
    Ok(space_id.to_owned())
}

fn ensure_real_dir_0700(path: &Path, label: &str) -> Result<(), DaemonError> {
    let _ = srx_sys::ensure_private_dir(path, label)
        .map_err(|e| DaemonError::BadRequest(format!("{label}: {e}")))?;
    Ok(())
}

fn summary_from_state(state: &MergedSpaceState) -> SpaceSummaryDto {
    SpaceSummaryDto {
        space_id: state.space_id.clone(),
        current_epoch: state.current_epoch,
        member_count: state.members.len(),
        revoked_count: state.revoked_members.len(),
        head_count: state.heads.len(),
    }
}

fn parse_node_and_check_space(
    space_id: &str,
    node_json: &str,
) -> Result<SpaceDagNode, DaemonError> {
    let node: SpaceDagNode = serde_json::from_str(node_json)
        .map_err(|e| DaemonError::BadRequest(format!("invalid SpaceDagNode JSON: {e}")))?;
    if node.space_id != space_id {
        return Err(DaemonError::BadRequest(format!(
            "node space_id '{}' does not match request space_id '{space_id}'",
            node.space_id
        )));
    }
    verify_space_dag_node(&node)
        .map_err(|e| DaemonError::BadRequest(format!("invalid SpaceDagNode signature: {e}")))?;
    Ok(node)
}

fn parse_header_and_verify(
    space_id: &str,
    expected_epoch: u64,
    expected_sha: &[u8; 32],
    state: &MergedSpaceState,
    header_json: &str,
) -> Result<DetachedEpochHeader, DaemonError> {
    let header: DetachedEpochHeader = serde_json::from_str(header_json)
        .map_err(|e| DaemonError::BadRequest(format!("invalid DetachedEpochHeader JSON: {e}")))?;
    if header.space_id != space_id || header.epoch != expected_epoch {
        return Err(DaemonError::BadRequest(
            "detached epoch header space_id or epoch mismatch".to_owned(),
        ));
    }
    header
        .validate_detached_header(&state.members, false)
        .map_err(|e| DaemonError::Policy(e.to_string()))?;
    let actual_sha = header
        .header_sha256()
        .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
    if &actual_sha != expected_sha {
        return Err(DaemonError::BadRequest(
            "detached epoch header sha256 does not match DAG node commitment".to_owned(),
        ));
    }
    Ok(header)
}

impl DaemonRuntime {
    fn spaces_root_dir(&self) -> PathBuf {
        self.config.state_dir.join("spaces")
    }

    fn space_db_path(&self, space_id: &str) -> Result<PathBuf, DaemonError> {
        let slug = validate_space_slug(space_id)?;
        let root = self.spaces_root_dir();
        ensure_real_dir_0700(&root, "spaces root")?;
        let dir = root.join(&slug);
        ensure_real_dir_0700(&dir, "space directory")?;
        Ok(dir.join("srx-spaces.db"))
    }

    fn open_existing_space_store(&self, space_id: &str) -> Result<SpacesStore, DaemonError> {
        let slug = validate_space_slug(space_id)?;
        let root = self.spaces_root_dir();
        let dir = root.join(&slug);
        let db_path = dir.join("srx-spaces.db");
        match fs::symlink_metadata(&db_path) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {}
            _ => {
                return Err(DaemonError::BadRequest(format!(
                    "space '{slug}' does not exist"
                )));
            }
        }
        SpacesStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))
    }

    fn enforce_space_policy(
        &self,
        space_id: &str,
        actor_role: Option<&str>,
        surface_kind: Option<SurfaceKind>,
        is_mutation: bool,
    ) -> Result<(), DaemonError> {
        let role = actor_role.unwrap_or("Operator");
        let surface = surface_kind.unwrap_or(SurfaceKind::Cli);
        let req = PolicyRequest {
            principal_type: "Peer".to_owned(),
            principal_id: format!("space-caller-{space_id}"),
            action: if is_mutation {
                "WriteFile".to_owned()
            } else {
                "ReadFile".to_owned()
            },
            resource_type: "File".to_owned(),
            resource_id: format!("spaces/{space_id}/srx-spaces.db"),
            context: PolicyContext {
                session_id: SessionId([0u8; 16]),
                autonomy_mode: AutonomyMode::SupervisedWave,
                sandbox_tier: SandboxTier::Tier2OsSandbox,
                egress_tier: EgressTier::AirgapLocal,
                agent_mode: AgentMode::Build,
                tainted_by_untrusted_read: false,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::OperatorSigned,
                action_risk: if is_mutation {
                    ActionRisk::LocalStateWrite
                } else {
                    ActionRisk::ReadOnly
                },
                human_approved: true,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: false,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: surface,
                peer_role: role.to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        let space_ctx = SpacePolicyContext {
            space_id: Some(space_id.to_owned()),
            member_role: Some(role.to_owned()),
            is_mutation,
        };
        let decision = {
            let guard = self
                .policy
                .read()
                .map_err(|_| DaemonError::Policy("policy lock poisoned".to_owned()))?;
            guard
                .evaluate_with_space_attrs(&req, &space_ctx, now_ns())
                .map_err(|e| DaemonError::Policy(e.to_string()))?
        };
        match decision.verdict {
            PolicyVerdict::Permit => Ok(()),
            PolicyVerdict::Forbid { rule_id } => Err(DaemonError::Policy(format!(
                "space policy denied ({rule_id})"
            ))),
            other => Err(DaemonError::Policy(format!(
                "space policy did not permit: {other:?}"
            ))),
        }
    }

    fn append_space_audit(
        &self,
        category: AuditCategory,
        actor: &str,
        payload_jcs: &str,
        ext_jcs: &str,
    ) -> Result<u64, DaemonError> {
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category,
            actor: actor.to_owned(),
            payload_jcs: payload_jcs.to_owned(),
            created_ns: now_ns(),
        };
        let audit = self
            .audit_db
            .lock()
            .map_err(|_| DaemonError::Store("audit_db lock poisoned".to_owned()))?;
        let ev = audit
            .append_event_with_ext(&entry, ext_jcs)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        Ok(ev.seq)
    }

    pub fn handle_space_create(
        &self,
        req: &SpaceCreateReq,
    ) -> Result<SpaceSummaryDto, DaemonError> {
        let slug = validate_space_slug(&req.space_id)?;
        self.enforce_space_policy(&slug, req.actor_role.as_deref(), req.surface_kind, true)?;
        let node = parse_node_and_check_space(&slug, &req.genesis_node_json)?;
        let (epoch, hdr_sha) = match &node.op {
            SpaceDagOp::Genesis {
                epoch,
                epoch_header_sha256,
                ..
            } => (*epoch, *epoch_header_sha256),
            _ => {
                return Err(DaemonError::BadRequest(
                    "CMD_SPACE_CREATE requires a Genesis DAG node".to_owned(),
                ));
            }
        };
        let merged = merge_space_dag(std::slice::from_ref(&node))
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        let header = match req.epoch_header_json.as_deref() {
            Some(raw) => Some(parse_header_and_verify(
                &slug, epoch, &hdr_sha, &merged, raw,
            )?),
            None => None,
        };
        let db_path = self.space_db_path(&slug)?;
        let store = SpacesStore::open(&db_path).map_err(|e| DaemonError::Store(e.to_string()))?;
        let existing = store
            .list_dag_nodes(&slug)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if !existing.is_empty() {
            return Err(DaemonError::BadRequest(format!(
                "space '{slug}' already exists"
            )));
        }
        store
            .append_dag_node(&node)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if let Some(hdr) = header {
            store
                .put_epoch_header(&hdr)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let summary = summary_from_state(&merged);
        let payload = serde_json::json!({
            "op": "space_create",
            "space_id": slug,
            "epoch": summary.current_epoch,
        })
        .to_string();
        let ext = serde_json::json!({
            "srx_space_v1": {
                "space_id": slug,
                "epoch": summary.current_epoch,
                "op": "create"
            }
        })
        .to_string();
        let _ = self.append_space_audit(AuditCategory::PolicyDecision, "srxd", &payload, &ext)?;
        Ok(summary)
    }

    pub fn handle_space_list(&self, req: &SpaceListReq) -> Result<SpaceListResp, DaemonError> {
        let limit = req.limit.unwrap_or(128).clamp(1, MAX_SPACE_LIST_LIMIT);
        let root = self.spaces_root_dir();
        if !root.exists() {
            return Ok(SpaceListResp { spaces: Vec::new() });
        }
        let meta = fs::symlink_metadata(&root)
            .map_err(|e| DaemonError::Io(format!("stat spaces root: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(DaemonError::BadRequest(
                "spaces root must be a real directory".to_owned(),
            ));
        }
        let mut names = Vec::new();
        for entry in
            fs::read_dir(&root).map_err(|e| DaemonError::Io(format!("read spaces root: {e}")))?
        {
            let entry = entry.map_err(|e| DaemonError::Io(format!("read spaces entry: {e}")))?;
            let path = entry.path();
            let Ok(emeta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if emeta.file_type().is_symlink() || !emeta.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && validate_space_slug(name).is_ok()
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        let mut spaces = Vec::new();
        for name in names.into_iter().take(limit) {
            if let Ok(store) = self.open_existing_space_store(&name)
                && let Ok(nodes) = store.list_dag_nodes(&name)
                && !nodes.is_empty()
                && let Ok(merged) = merge_space_dag(&nodes)
            {
                spaces.push(summary_from_state(&merged));
            }
        }
        Ok(SpaceListResp { spaces })
    }

    #[allow(clippy::too_many_arguments)]
    fn append_space_node_inner(
        &self,
        space_id: &str,
        node_json: &str,
        epoch_header_json: Option<&str>,
        actor_role: Option<&str>,
        surface_kind: Option<SurfaceKind>,
        op_label: &str,
        validate_op: impl FnOnce(&SpaceDagOp) -> Result<Option<(u64, [u8; 32])>, DaemonError>,
    ) -> Result<SpaceDagAppendResp, DaemonError> {
        let slug = validate_space_slug(space_id)?;
        self.enforce_space_policy(&slug, actor_role, surface_kind, true)?;
        let node = parse_node_and_check_space(&slug, node_json)?;
        let hdr_expect = validate_op(&node.op)?;
        let store = self.open_existing_space_store(&slug)?;
        let mut nodes = store
            .list_dag_nodes(&slug)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        nodes.push(node.clone());
        let merged = merge_space_dag(&nodes).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let header = match (epoch_header_json, hdr_expect) {
            (Some(raw), Some((epoch, sha))) => {
                Some(parse_header_and_verify(&slug, epoch, &sha, &merged, raw)?)
            }
            (Some(_), None) => {
                return Err(DaemonError::BadRequest(
                    "epoch_header_json is not valid for this DAG op".to_owned(),
                ));
            }
            (None, _) => None,
        };
        store
            .append_dag_node(&node)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        if let Some(hdr) = header {
            store
                .put_epoch_header(&hdr)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let summary = summary_from_state(&merged);
        let node_hash_hex = hex_encode_bytes(&node.node_hash);
        let payload = serde_json::json!({
            "op": op_label,
            "space_id": slug,
            "epoch": summary.current_epoch,
            "node_hash": node_hash_hex,
        })
        .to_string();
        let ext = serde_json::json!({
            "srx_space_v1": {
                "space_id": slug,
                "epoch": summary.current_epoch,
                "op": op_label
            }
        })
        .to_string();
        let _ = self.append_space_audit(AuditCategory::PolicyDecision, "srxd", &payload, &ext)?;
        Ok(SpaceDagAppendResp {
            summary,
            node_hash_hex,
        })
    }

    pub fn handle_space_dag_append(
        &self,
        req: &SpaceDagAppendReq,
    ) -> Result<SpaceDagAppendResp, DaemonError> {
        self.append_space_node_inner(
            &req.space_id,
            &req.node_json,
            req.epoch_header_json.as_deref(),
            req.actor_role.as_deref(),
            req.surface_kind,
            "dag_append",
            |op| match op {
                SpaceDagOp::Genesis { .. } => Err(DaemonError::BadRequest(
                    "use CMD_SPACE_CREATE for Genesis nodes".to_owned(),
                )),
                SpaceDagOp::AddMember {
                    epoch,
                    epoch_header_sha256,
                    ..
                } => Ok(Some((*epoch, *epoch_header_sha256))),
                SpaceDagOp::GrantRole { .. } => Ok(None),
                SpaceDagOp::RotateEpoch {
                    new_epoch,
                    epoch_header_sha256,
                    ..
                }
                | SpaceDagOp::RemoveMemberAndRotate {
                    new_epoch,
                    epoch_header_sha256,
                    ..
                } => Ok(Some((*new_epoch, *epoch_header_sha256))),
            },
        )
    }

    pub fn handle_space_rotate_epoch(
        &self,
        req: &SpaceRotateEpochReq,
    ) -> Result<SpaceDagAppendResp, DaemonError> {
        self.append_space_node_inner(
            &req.space_id,
            &req.node_json,
            req.epoch_header_json.as_deref(),
            req.actor_role.as_deref(),
            req.surface_kind,
            "rotate_epoch",
            |op| match op {
                SpaceDagOp::RotateEpoch {
                    new_epoch,
                    epoch_header_sha256,
                    ..
                } => Ok(Some((*new_epoch, *epoch_header_sha256))),
                _ => Err(DaemonError::BadRequest(
                    "CMD_SPACE_ROTATE_EPOCH requires RotateEpoch op".to_owned(),
                )),
            },
        )
    }

    pub fn handle_space_role_grant(
        &self,
        req: &SpaceRoleGrantReq,
    ) -> Result<SpaceDagAppendResp, DaemonError> {
        self.append_space_node_inner(
            &req.space_id,
            &req.node_json,
            None,
            req.actor_role.as_deref(),
            req.surface_kind,
            "role_grant",
            |op| match op {
                SpaceDagOp::GrantRole { .. } => Ok(None),
                _ => Err(DaemonError::BadRequest(
                    "CMD_SPACE_ROLE_GRANT requires GrantRole op".to_owned(),
                )),
            },
        )
    }

    pub fn handle_space_member_remove(
        &self,
        req: &SpaceMemberRemoveReq,
    ) -> Result<SpaceDagAppendResp, DaemonError> {
        self.append_space_node_inner(
            &req.space_id,
            &req.node_json,
            req.epoch_header_json.as_deref(),
            req.actor_role.as_deref(),
            req.surface_kind,
            "remove_member_and_rotate",
            |op| match op {
                SpaceDagOp::RemoveMemberAndRotate {
                    new_epoch,
                    epoch_header_sha256,
                    ..
                } => Ok(Some((*new_epoch, *epoch_header_sha256))),
                _ => Err(DaemonError::BadRequest(
                    "CMD_SPACE_MEMBER_REMOVE requires RemoveMemberAndRotate op".to_owned(),
                )),
            },
        )
    }

    pub fn handle_space_dag_sync(
        &self,
        req: &SpaceDagSyncReq,
    ) -> Result<SpaceDagSyncResp, DaemonError> {
        let slug = validate_space_slug(&req.space_id)?;
        self.enforce_space_policy(&slug, req.actor_role.as_deref(), req.surface_kind, false)?;
        let mut known = BTreeSet::new();
        for raw_hex in &req.known_node_hashes_hex {
            known.insert(decode_hex_fixed::<32>(raw_hex, "known_node_hash")?);
        }
        let store = self.open_existing_space_store(&slug)?;
        let nodes = store
            .list_dag_nodes(&slug)
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let merged = merge_space_dag(&nodes).map_err(|e| DaemonError::Policy(e.to_string()))?;
        let mut missing_nodes_json = Vec::new();
        for n in &nodes {
            if !known.contains(&n.node_hash) {
                let encoded = serde_json::to_string(n)
                    .map_err(|e| DaemonError::Store(format!("encode space DAG node: {e}")))?;
                missing_nodes_json.push(encoded);
            }
        }
        let current_epoch_header_json = match store
            .get_epoch_header(&slug, merged.current_epoch)
            .map_err(|e| DaemonError::Store(e.to_string()))?
        {
            Some((_sha, hdr)) => Some(
                serde_json::to_string(&hdr)
                    .map_err(|e| DaemonError::Store(format!("encode epoch header: {e}")))?,
            ),
            None => None,
        };
        Ok(SpaceDagSyncResp {
            space_id: slug,
            missing_nodes_json,
            current_epoch: merged.current_epoch,
            current_epoch_header_json,
        })
    }

    pub fn handle_space_approval_edit_confirm(
        &self,
        req: &SpaceApprovalEditConfirmReq,
    ) -> Result<SpaceApprovalEditConfirmResp, DaemonError> {
        let slug = validate_space_slug(&req.space_id)?;
        self.enforce_space_policy(&slug, req.actor_role.as_deref(), req.surface_kind, true)?;
        let request_id = decode_hex_fixed::<16>(&req.request_id_hex, "request_id_hex")?;
        let action_digest = decode_hex_fixed::<32>(&req.action_digest_hex, "action_digest_hex")?;
        let _edited_patch_sha256 =
            decode_hex_fixed::<32>(&req.edited_patch_sha256_hex, "edited_patch_sha256_hex")?;
        let store = self.open_existing_space_store(&slug)?;
        let accepted = store
            .consume_approval_request_cas(&slug, request_id, action_digest, now_ns())
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        let audit_seq = if accepted {
            let payload = serde_json::json!({
                "op": "space_approval_edit_confirm",
                "space_id": slug,
                "request_id": hex_encode_bytes(&request_id),
            })
            .to_string();
            let ext = serde_json::json!({
                "srx_edit_approval_v1": {
                    "space_id": slug,
                    "edited_patch_sha256": req.edited_patch_sha256_hex.to_ascii_lowercase(),
                }
            })
            .to_string();
            Some(self.append_space_audit(
                AuditCategory::TaskLifecycle,
                &req.actor,
                &payload,
                &ext,
            )?)
        } else {
            None
        };
        Ok(SpaceApprovalEditConfirmResp {
            accepted,
            space_id: slug,
            request_id_hex: hex_encode_bytes(&request_id),
            audit_seq,
        })
    }
}
