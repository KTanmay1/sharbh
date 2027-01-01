//! Persistence helpers for Pi Roam parity `KERNEL_V12` `STRICT` tables.

use crate::KernelStore;
use rusqlite::{OptionalExtension, params};
use srx_kernel::KernelError;
use srx_proto::{
    RoamCanvasOpDto, RoamCanvasTool, RoamInboxItemDto, RoamInheritMode, RoamInviteDto,
    RoamMessageHitDto, RoamOnboardingDto, RoamPlaceDto, RoamPlaceKind, RoamPlaceMoveResp,
    RoamRequestKind, RoamRole, RoamRoleSetResp, RoamThingDto, RoamThingKind,
};
use std::collections::{BTreeMap, BTreeSet};

fn place_kind_from_u8(v: u8) -> RoamPlaceKind {
    match v {
        0 => RoamPlaceKind::Global,
        2 => RoamPlaceKind::Session,
        3 => RoamPlaceKind::Custom,
        _ => RoamPlaceKind::Project,
    }
}

fn thing_kind_from_u8(v: u8) -> RoamThingKind {
    match v {
        1 => RoamThingKind::Canvas,
        2 => RoamThingKind::Widget,
        3 => RoamThingKind::Instructions,
        4 => RoamThingKind::SessionDefaults,
        5 => RoamThingKind::CodingTools,
        6 => RoamThingKind::Provider,
        7 => RoamThingKind::SshHost,
        8 => RoamThingKind::McpServer,
        9 => RoamThingKind::A2aPolicy,
        _ => RoamThingKind::Document,
    }
}

fn inherit_mode_from_u8(v: u8) -> RoamInheritMode {
    match v {
        1 => RoamInheritMode::OverrideHere,
        2 => RoamInheritMode::DisableHere,
        _ => RoamInheritMode::Inherit,
    }
}

fn role_from_u8(v: u8) -> RoamRole {
    match v {
        1 => RoamRole::Viewer,
        2 => RoamRole::Participant,
        3 => RoamRole::Editor,
        4 => RoamRole::Admin,
        _ => RoamRole::None,
    }
}

fn request_kind_from_u8(v: u8) -> RoamRequestKind {
    match v {
        1 => RoamRequestKind::Elevation,
        2 => RoamRequestKind::MakeThing,
        3 => RoamRequestKind::SignIn,
        _ => RoamRequestKind::Question,
    }
}

fn canvas_tool_from_u8(v: u8) -> RoamCanvasTool {
    match v {
        1 => RoamCanvasTool::Box,
        2 => RoamCanvasTool::Ellipse,
        3 => RoamCanvasTool::Line,
        4 => RoamCanvasTool::Arrow,
        5 => RoamCanvasTool::Text,
        6 => RoamCanvasTool::Eraser,
        _ => RoamCanvasTool::Pen,
    }
}

/// One Roam Thing row used by the move-preview inheritance resolver.
struct RoamThingRow {
    place_id: String,
    kind_u8: u8,
    mode_u8: u8,
    title: String,
}

/// Returns the `(kind, title)` keys that `place_id` inherits from its ancestors.
///
/// Store-side mirror of `srx-kit::roam::resolve_inherited_things`, needed
/// because `srx-store` (`L0`) cannot depend on `srx-kit` (`L1`). The function
/// walks up the parent chain. It stops at an `inherit_things` barrier, a cycle,
/// or depth `64`. It then applies each ancestor's Things from the top down:
/// `OverrideHere` replaces an inherited key and `DisableHere` removes it.
/// `parent_of_target` sets the parent used for `place_id`, so a move preview can
/// substitute the target parent. The place's own Things are excluded.
fn inherited_thing_keys(
    places: &BTreeMap<String, (Option<String>, bool)>,
    things: &[RoamThingRow],
    place_id: &str,
    parent_of_target: Option<&str>,
) -> BTreeSet<(u8, String)> {
    let mut chain: Vec<String> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut cur = Some(place_id.to_owned());
    while let Some(pid) = cur {
        if chain.len() >= 64 || !visited.insert(pid.clone()) {
            break;
        }
        chain.push(pid.clone());
        let Some((parent, inherit)) = places.get(&pid) else {
            break;
        };
        if !inherit {
            break;
        }
        cur = if pid == place_id {
            parent_of_target.map(str::to_owned)
        } else {
            parent.clone()
        };
    }
    chain.reverse();

    let mut effective: BTreeMap<(u8, String), bool> = BTreeMap::new();
    for pid in &chain {
        for t in things.iter().filter(|t| &t.place_id == pid) {
            let key = (t.kind_u8, t.title.clone());
            if t.mode_u8 == 2 {
                effective.remove(&key);
            } else {
                effective.insert(key, pid != place_id);
            }
        }
    }
    effective
        .into_iter()
        .filter_map(|(key, inherited)| inherited.then_some(key))
        .collect()
}

impl KernelStore {
    pub fn upsert_roam_place(&self, p: &RoamPlaceDto, now_ns: i64) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_places (place_id, parent_id, kind_u8, title, private_flag, inherit_things, pinned, archived, created_ns, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT(place_id) DO UPDATE SET
               parent_id = excluded.parent_id,
               kind_u8 = excluded.kind_u8,
               title = excluded.title,
               private_flag = excluded.private_flag,
               inherit_things = excluded.inherit_things,
               pinned = excluded.pinned,
               archived = excluded.archived,
               updated_ns = excluded.updated_ns",
            params![
                p.place_id,
                p.parent_id,
                p.kind as u8,
                p.title,
                i64::from(p.private_flag),
                i64::from(p.inherit_things),
                i64::from(p.pinned),
                i64::from(p.archived),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_roam_place: {e}")))?;
        Ok(())
    }

    pub fn list_roam_places(
        &self,
        include_archived: bool,
        limit: usize,
    ) -> Result<Vec<RoamPlaceDto>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let lim = limit.clamp(1, 200) as i64;
        let sql = if include_archived {
            "SELECT place_id, parent_id, kind_u8, title, private_flag, inherit_things, pinned, archived, updated_ns
             FROM roam_places ORDER BY pinned DESC, updated_ns DESC LIMIT ?1"
        } else {
            "SELECT place_id, parent_id, kind_u8, title, private_flag, inherit_things, pinned, archived, updated_ns
             FROM roam_places WHERE archived = 0 ORDER BY pinned DESC, updated_ns DESC LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("list_roam_places prepare: {e}")))?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok(RoamPlaceDto {
                    place_id: r.get(0)?,
                    parent_id: r.get(1)?,
                    kind: place_kind_from_u8(r.get::<_, u8>(2)?),
                    title: r.get(3)?,
                    private_flag: r.get::<_, i64>(4)? != 0,
                    inherit_things: r.get::<_, i64>(5)? != 0,
                    pinned: r.get::<_, i64>(6)? != 0,
                    archived: r.get::<_, i64>(7)? != 0,
                    updated_ns: r.get(8)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("list_roam_places query: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("list_roam_places row: {e}")))
    }

    pub fn upsert_roam_thing(&self, t: &RoamThingDto, now_ns: i64) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_things (thing_id, place_id, kind_u8, is_config, inherit_mode_u8, title, payload_json, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(thing_id) DO UPDATE SET
               place_id = excluded.place_id,
               kind_u8 = excluded.kind_u8,
               is_config = excluded.is_config,
               inherit_mode_u8 = excluded.inherit_mode_u8,
               title = excluded.title,
               payload_json = excluded.payload_json,
               updated_ns = excluded.updated_ns",
            params![
                t.thing_id,
                t.place_id,
                t.kind as u8,
                i64::from(t.kind.is_config()),
                t.inherit_mode as u8,
                t.title,
                t.payload_json,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_roam_thing: {e}")))?;
        Ok(())
    }

    pub fn list_roam_things(
        &self,
        include_config: bool,
        limit: usize,
    ) -> Result<Vec<RoamThingDto>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let lim = limit.clamp(1, 200) as i64;
        let sql = if include_config {
            "SELECT thing_id, place_id, kind_u8, inherit_mode_u8, title, payload_json, updated_ns
             FROM roam_things WHERE thing_id NOT LIKE 'plugin:%' ORDER BY is_config ASC, updated_ns DESC LIMIT ?1"
        } else {
            "SELECT thing_id, place_id, kind_u8, inherit_mode_u8, title, payload_json, updated_ns
             FROM roam_things WHERE is_config = 0 AND thing_id NOT LIKE 'plugin:%' ORDER BY updated_ns DESC LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("list_roam_things prepare: {e}")))?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok(RoamThingDto {
                    thing_id: r.get(0)?,
                    place_id: r.get(1)?,
                    kind: thing_kind_from_u8(r.get::<_, u8>(2)?),
                    inherit_mode: inherit_mode_from_u8(r.get::<_, u8>(3)?),
                    title: r.get(4)?,
                    payload_json: r.get(5)?,
                    updated_ns: r.get(6)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("list_roam_things query: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("list_roam_things row: {e}")))
    }

    pub fn set_roam_place_role(
        &self,
        place_id: &str,
        principal_id: &str,
        principal_kind: &str,
        role: RoamRole,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_place_roles (place_id, principal_id, principal_kind, role_u8, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(place_id, principal_id) DO UPDATE SET
               principal_kind = excluded.principal_kind,
               role_u8 = excluded.role_u8,
               updated_ns = excluded.updated_ns",
            params![place_id, principal_id, principal_kind, role as u8, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("set_roam_place_role: {e}")))?;
        Ok(())
    }

    pub fn get_roam_place_role(
        &self,
        place_id: &str,
        principal_id: &str,
    ) -> Result<RoamRole, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let val: Option<u8> = conn
            .query_row(
                "SELECT role_u8 FROM roam_place_roles WHERE place_id = ?1 AND principal_id = ?2",
                params![place_id, principal_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_roam_place_role: {e}")))?;
        Ok(val.map_or(RoamRole::None, role_from_u8))
    }

    pub fn create_roam_invite(&self, inv: &RoamInviteDto, now_ns: i64) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_invites (invite_id, slug, scope_place_id, scope_thing_id, role_u8, max_uses, used_count, expires_ns, revoked_ns, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
            params![
                inv.invite_id,
                inv.slug,
                inv.scope_place_id,
                inv.scope_thing_id,
                inv.role as u8,
                inv.max_uses,
                inv.used_count,
                inv.expires_ns,
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("create_roam_invite: {e}")))?;
        Ok(())
    }

    pub fn revoke_roam_invite(&self, invite_id: &str, now_ns: i64) -> Result<bool, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let n = conn
            .execute(
                "UPDATE roam_invites SET revoked_ns = ?2 WHERE invite_id = ?1 AND revoked_ns IS NULL",
                params![invite_id, now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("revoke_roam_invite: {e}")))?;
        Ok(n > 0)
    }

    pub fn list_roam_invites(&self, limit: usize) -> Result<Vec<RoamInviteDto>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let lim = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT invite_id, slug, scope_place_id, scope_thing_id, role_u8, max_uses, used_count, expires_ns, revoked_ns
                 FROM roam_invites ORDER BY created_ns DESC LIMIT ?1",
            )
            .map_err(|e| KernelError::Storage(format!("list_roam_invites prepare: {e}")))?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok(RoamInviteDto {
                    invite_id: r.get(0)?,
                    slug: r.get(1)?,
                    scope_place_id: r.get(2)?,
                    scope_thing_id: r.get(3)?,
                    role: role_from_u8(r.get::<_, u8>(4)?),
                    max_uses: r.get(5)?,
                    used_count: r.get(6)?,
                    expires_ns: r.get(7)?,
                    revoked_ns: r.get(8)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("list_roam_invites query: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("list_roam_invites row: {e}")))
    }

    /// Atomically validates and redeems a scoped Invite link, incrementing `used_count`
    /// and assigning the invite's scoped Place role inside one SQLite transaction.
    pub fn redeem_roam_invite(
        &self,
        slug: &str,
        principal_id: &str,
        principal_kind: &str,
        now_ns: i64,
    ) -> Result<RoamRoleSetResp, KernelError> {
        let slug = slug.trim();
        let principal_id = principal_id.trim();
        if slug.is_empty() {
            return Err(KernelError::Storage(
                "Invite slug must be non-empty".to_owned(),
            ));
        }
        if principal_id.is_empty() {
            return Err(KernelError::Storage(
                "principal_id must be non-empty".to_owned(),
            ));
        }
        let principal_kind = match principal_kind.trim() {
            "" => "person",
            other => other,
        };
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("redeem_roam_invite tx: {e}")))?;
        type RoamInviteRow = (String, String, u8, u32, u32, i64, Option<i64>);
        let row: Option<RoamInviteRow> = tx
            .query_row(
                "SELECT invite_id, scope_place_id, role_u8, max_uses, used_count, expires_ns, revoked_ns
                 FROM roam_invites WHERE slug = ?1",
                params![slug],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("redeem_roam_invite select: {e}")))?;
        let Some((
            invite_id,
            scope_place_id,
            role_u8,
            max_uses,
            used_count,
            expires_ns,
            revoked_ns,
        )) = row
        else {
            return Err(KernelError::Storage(format!("Unknown invite slug: {slug}")));
        };
        if revoked_ns.is_some() {
            return Err(KernelError::Storage("Invite has been revoked".to_owned()));
        }
        if expires_ns > 0 && expires_ns <= now_ns {
            return Err(KernelError::Storage("Invite has expired".to_owned()));
        }
        if max_uses > 0 && used_count >= max_uses {
            return Err(KernelError::Storage("Invite max uses reached".to_owned()));
        }
        let role = role_from_u8(role_u8);
        if role == RoamRole::Admin {
            return Err(KernelError::Storage(
                "Invite links cannot grant Admin directly".to_owned(),
            ));
        }
        if role == RoamRole::None {
            return Err(KernelError::Storage(
                "Invite links must grant a non-None role".to_owned(),
            ));
        }
        let place_archived: Option<i64> = tx
            .query_row(
                "SELECT archived FROM roam_places WHERE place_id = ?1",
                params![scope_place_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("redeem_roam_invite place check: {e}")))?;
        let Some(archived) = place_archived else {
            return Err(KernelError::Storage(format!(
                "Invite scope place does not exist: {scope_place_id}"
            )));
        };
        if archived != 0 {
            return Err(KernelError::Storage(
                "Cannot redeem invite for an archived Place".to_owned(),
            ));
        }
        let existing_role_u8: Option<u8> = tx
            .query_row(
                "SELECT role_u8 FROM roam_place_roles WHERE place_id = ?1 AND principal_id = ?2",
                params![scope_place_id, principal_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("redeem_roam_invite role check: {e}")))?;
        let effective_role = role_from_u8(existing_role_u8.unwrap_or(0).max(role as u8));
        tx.execute(
            "UPDATE roam_invites SET used_count = used_count + 1 WHERE invite_id = ?1",
            params![invite_id],
        )
        .map_err(|e| KernelError::Storage(format!("redeem_roam_invite update: {e}")))?;
        tx.execute(
            "INSERT INTO roam_place_roles (place_id, principal_id, principal_kind, role_u8, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(place_id, principal_id) DO UPDATE SET
               principal_kind = excluded.principal_kind,
               role_u8 = max(roam_place_roles.role_u8, excluded.role_u8),
               updated_ns = excluded.updated_ns",
            params![scope_place_id, principal_id, principal_kind, role as u8, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("redeem_roam_invite role: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("redeem_roam_invite commit: {e}")))?;
        Ok(RoamRoleSetResp {
            place_id: scope_place_id,
            principal_id: principal_id.to_owned(),
            role: effective_role,
            accepted: true,
        })
    }

    pub fn set_roam_read_mark(
        &self,
        session_id: &str,
        principal_id: &str,
        last_answered_ns: i64,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_read_marks (session_id, principal_id, last_answered_ns, updated_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id, principal_id) DO UPDATE SET
               last_answered_ns = max(roam_read_marks.last_answered_ns, excluded.last_answered_ns),
               updated_ns = excluded.updated_ns",
            params![session_id, principal_id, last_answered_ns, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("set_roam_read_mark: {e}")))?;
        Ok(())
    }

    pub fn insert_roam_inbox_request(
        &self,
        item: &RoamInboxItemDto,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_inbox_requests
             (request_id, session_id, place_id, kind_u8, title, detail_json, status, created_ns, resolved_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                item.request_id,
                item.session_id,
                item.place_id,
                item.kind as u8,
                item.title,
                item.detail_json,
                item.status,
                if item.created_ns == 0 { now_ns } else { item.created_ns },
                item.resolved_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("insert_roam_inbox_request: {e}")))?;
        Ok(())
    }

    pub fn list_roam_inbox_requests(
        &self,
        limit: usize,
    ) -> Result<Vec<RoamInboxItemDto>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let lim = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT request_id, session_id, place_id, kind_u8, title, detail_json, status, created_ns, resolved_ns
                 FROM roam_inbox_requests ORDER BY created_ns DESC LIMIT ?1",
            )
            .map_err(|e| KernelError::Storage(format!("list_roam_inbox prepare: {e}")))?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok(RoamInboxItemDto {
                    request_id: r.get(0)?,
                    session_id: r.get(1)?,
                    place_id: r.get(2)?,
                    kind: request_kind_from_u8(r.get::<_, u8>(3)?),
                    title: r.get(4)?,
                    detail_json: r.get(5)?,
                    status: r.get(6)?,
                    created_ns: r.get(7)?,
                    resolved_ns: r.get(8)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("list_roam_inbox query: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("list_roam_inbox row: {e}")))
    }

    pub fn resolve_roam_inbox_request(
        &self,
        request_id: &str,
        status: &str,
        now_ns: i64,
    ) -> Result<Option<RoamInboxItemDto>, KernelError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("resolve_roam_inbox_request tx: {e}")))?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT status FROM roam_inbox_requests WHERE request_id = ?1",
                params![request_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("resolve_roam_inbox_request select: {e}")))?;
        let Some(cur_status) = existing else {
            return Ok(None);
        };
        if cur_status != "pending" {
            return Err(KernelError::Storage(format!(
                "Inbox request '{request_id}' is already resolved ({cur_status})"
            )));
        }
        tx.execute(
            "UPDATE roam_inbox_requests SET status = ?2, resolved_ns = ?3 WHERE request_id = ?1 AND status = 'pending'",
            params![request_id, status, now_ns],
        )
        .map_err(|e| KernelError::Storage(format!("resolve_roam_inbox_request: {e}")))?;
        let row = tx
            .query_row(
                "SELECT request_id, session_id, place_id, kind_u8, title, detail_json, status, created_ns, resolved_ns
                 FROM roam_inbox_requests WHERE request_id = ?1",
                params![request_id],
                |r| {
                    Ok(RoamInboxItemDto {
                        request_id: r.get(0)?,
                        session_id: r.get(1)?,
                        place_id: r.get(2)?,
                        kind: request_kind_from_u8(r.get::<_, u8>(3)?),
                        title: r.get(4)?,
                        detail_json: r.get(5)?,
                        status: r.get(6)?,
                        created_ns: r.get(7)?,
                        resolved_ns: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("resolve_roam_inbox fetch: {e}")))?;
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("resolve_roam_inbox commit: {e}")))?;
        Ok(row)
    }

    pub fn append_roam_canvas_op(&self, op: &RoamCanvasOpDto) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO roam_canvas_ops (op_id, place_id, author_id, tool_u8, payload_json, undone, created_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                op.op_id,
                op.place_id,
                op.author_id,
                op.tool as u8,
                op.payload_json,
                i64::from(op.undone),
                op.created_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("append_roam_canvas_op: {e}")))?;
        Ok(())
    }

    pub fn undo_last_roam_canvas_op(
        &self,
        place_id: &str,
        author_id: &str,
    ) -> Result<bool, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let target: Option<String> = conn
            .query_row(
                "SELECT op_id FROM roam_canvas_ops
                 WHERE place_id = ?1 AND author_id = ?2 AND undone = 0
                 ORDER BY created_ns DESC, rowid DESC LIMIT 1",
                params![place_id, author_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("undo_last_roam_canvas_op select: {e}")))?;
        let Some(op_id) = target else {
            return Ok(false);
        };
        conn.execute(
            "UPDATE roam_canvas_ops SET undone = 1 WHERE op_id = ?1",
            params![op_id],
        )
        .map_err(|e| KernelError::Storage(format!("undo_last_roam_canvas_op update: {e}")))?;
        Ok(true)
    }

    pub fn list_roam_canvas_ops(
        &self,
        place_id: &str,
        limit: usize,
    ) -> Result<Vec<RoamCanvasOpDto>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let lim = limit.clamp(1, 200) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT op_id, place_id, author_id, tool_u8, payload_json, undone, created_ns
                 FROM roam_canvas_ops WHERE place_id = ?1 AND undone = 0 ORDER BY created_ns ASC LIMIT ?2",
            )
            .map_err(|e| KernelError::Storage(format!("list_roam_canvas_ops prepare: {e}")))?;
        let rows = stmt
            .query_map(params![place_id, lim], |r| {
                Ok(RoamCanvasOpDto {
                    op_id: r.get(0)?,
                    place_id: r.get(1)?,
                    author_id: r.get(2)?,
                    tool: canvas_tool_from_u8(r.get::<_, u8>(3)?),
                    payload_json: r.get(4)?,
                    undone: r.get::<_, i64>(5)? != 0,
                    created_ns: r.get(6)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("list_roam_canvas_ops query: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("list_roam_canvas_ops row: {e}")))
    }

    pub fn index_roam_message(
        &self,
        msg_id: &str,
        session_id: &str,
        place_id: &str,
        sender_label: &str,
        body_scrubbed: &str,
        committed_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT OR REPLACE INTO roam_message_search
             (msg_id, session_id, place_id, sender_label, body_scrubbed, committed_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                msg_id,
                session_id,
                place_id,
                sender_label,
                body_scrubbed,
                committed_ns
            ],
        )
        .map_err(|e| KernelError::Storage(format!("index_roam_message: {e}")))?;
        Ok(())
    }

    pub fn search_roam_messages(
        &self,
        query: &str,
        place_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RoamMessageHitDto>, KernelError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let mut escaped = String::with_capacity(trimmed.len());
        for ch in trimmed.chars() {
            if matches!(ch, '\\' | '%' | '_') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let lim = limit.clamp(1, 200) as i64;
        let pat = format!("%{escaped}%");
        let (sql, use_place) = if place_id.is_some() {
            (
                "SELECT msg_id, session_id, place_id, sender_label, substr(body_scrubbed, 1, 240), committed_ns
                 FROM roam_message_search
                 WHERE place_id = ?2 AND body_scrubbed LIKE ?1 ESCAPE '\\'
                 ORDER BY committed_ns DESC LIMIT ?3",
                true,
            )
        } else {
            (
                "SELECT msg_id, session_id, place_id, sender_label, substr(body_scrubbed, 1, 240), committed_ns
                 FROM roam_message_search
                 WHERE body_scrubbed LIKE ?1 ESCAPE '\\'
                 ORDER BY committed_ns DESC LIMIT ?2",
                false,
            )
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| KernelError::Storage(format!("search_roam_messages prepare: {e}")))?;
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok(RoamMessageHitDto {
                msg_id: r.get(0)?,
                session_id: r.get(1)?,
                place_id: r.get(2)?,
                sender_label: r.get(3)?,
                snippet: r.get(4)?,
                committed_ns: r.get(5)?,
            })
        };
        let rows = if use_place {
            stmt.query_map(params![pat, place_id.unwrap_or_default(), lim], mapper)
        } else {
            stmt.query_map(params![pat, lim], mapper)
        }
        .map_err(|e| KernelError::Storage(format!("search_roam_messages query: {e}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("search_roam_messages row: {e}")))
    }

    /// Returns the latest scrubbed handoff summary and timestamp for `session_id`, if any.
    pub fn latest_roam_handoff_for_session(
        &self,
        session_id: &str,
    ) -> Result<Option<(String, i64)>, KernelError> {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        conn.query_row(
            "SELECT body_scrubbed, committed_ns
             FROM roam_message_search
             WHERE session_id = ?1 AND sender_label = 'handoff'
             ORDER BY committed_ns DESC
             LIMIT 1",
            params![trimmed],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(|e| KernelError::Storage(format!("latest_roam_handoff_for_session: {e}")))
    }

    pub fn upsert_roam_onboarding(
        &self,
        state: &RoamOnboardingDto,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let masked = state.completed_mask & 0x0FFF;
        let step = state.current_step.min(11);
        conn.execute(
            "INSERT INTO roam_onboarding_state (profile_id, completed_mask, current_step, dismissed, updated_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(profile_id) DO UPDATE SET
               completed_mask = excluded.completed_mask,
               current_step = excluded.current_step,
               dismissed = excluded.dismissed,
               updated_ns = excluded.updated_ns",
            params![
                state.profile_id,
                masked,
                step,
                i64::from(state.dismissed),
                now_ns,
            ],
        )
        .map_err(|e| KernelError::Storage(format!("upsert_roam_onboarding: {e}")))?;
        Ok(())
    }

    pub fn get_roam_onboarding(&self, profile_id: &str) -> Result<RoamOnboardingDto, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let found = conn
            .query_row(
                "SELECT profile_id, completed_mask, current_step, dismissed, updated_ns
                 FROM roam_onboarding_state WHERE profile_id = ?1",
                params![profile_id],
                |r| {
                    Ok(RoamOnboardingDto {
                        profile_id: r.get(0)?,
                        completed_mask: r.get(1)?,
                        current_step: r.get(2)?,
                        dismissed: r.get::<_, i64>(3)? != 0,
                        reset: false,
                        updated_ns: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KernelError::Storage(format!("get_roam_onboarding: {e}")))?;
        Ok(found.unwrap_or_else(|| RoamOnboardingDto {
            profile_id: profile_id.to_owned(),
            ..RoamOnboardingDto::default()
        }))
    }

    /// Archives or restores a Place and all of its descendants in one transaction.
    pub fn archive_roam_place_subtree(
        &self,
        place_id: &str,
        restore: bool,
        now_ns: i64,
    ) -> Result<usize, KernelError> {
        if place_id == "global" {
            return Err(KernelError::Storage(
                "Global place cannot be archived".to_owned(),
            ));
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("archive_roam_place_subtree tx: {e}")))?;
        let all_edges: Vec<(String, Option<String>, bool)> = {
            let mut stmt = tx
                .prepare("SELECT place_id, parent_id, archived FROM roam_places")
                .map_err(|e| {
                    KernelError::Storage(format!("archive_roam_place_subtree scan: {e}"))
                })?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)))
                .map_err(|e| {
                    KernelError::Storage(format!("archive_roam_place_subtree query: {e}"))
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| KernelError::Storage(format!("archive_roam_place_subtree row: {e}")))?
        };
        let Some((_, target_parent_opt, _)) = all_edges.iter().find(|(id, _, _)| id == place_id)
        else {
            return Err(KernelError::Storage(format!("Unknown place: {place_id}")));
        };
        if restore {
            let mut visited = BTreeSet::new();
            let mut cur = target_parent_opt.as_deref();
            let mut hops = 0usize;
            while let Some(anc_id) = cur {
                if hops >= 64 || !visited.insert(anc_id) {
                    break;
                }
                hops += 1;
                if let Some((_, next_parent, is_arch)) =
                    all_edges.iter().find(|(id, _, _)| id == anc_id)
                {
                    if *is_arch {
                        return Err(KernelError::Storage(
                            "Cannot restore a Place whose ancestor is archived".to_owned(),
                        ));
                    }
                    cur = next_parent.as_deref();
                } else {
                    break;
                }
            }
        }
        let mut subtree = BTreeSet::new();
        subtree.insert(place_id.to_owned());
        loop {
            let before = subtree.len();
            for (id, parent, _) in &all_edges {
                if let Some(p) = parent
                    && subtree.contains(p)
                {
                    subtree.insert(id.clone());
                }
            }
            if subtree.len() == before {
                break;
            }
        }
        let flag = if restore { 0i64 } else { 1i64 };
        for id in &subtree {
            tx.execute(
                "UPDATE roam_places SET archived = ?2, updated_ns = ?3 WHERE place_id = ?1",
                params![id, flag, now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("archive_roam_place_subtree update: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("archive_roam_place_subtree commit: {e}")))?;
        Ok(subtree.len())
    }

    /// Moves a Place under `target_parent_id` with cycle rejection and `MovePreview` stats.
    pub fn move_roam_place(
        &self,
        place_id: &str,
        target_parent_id: &str,
        dry_run: bool,
        now_ns: i64,
    ) -> Result<RoamPlaceMoveResp, KernelError> {
        if place_id == "global" {
            return Err(KernelError::Storage(
                "Global place cannot be moved".to_owned(),
            ));
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| KernelError::Storage(format!("move_roam_place tx: {e}")))?;
        let (places_map, archived_ids) = {
            let mut stmt = tx
                .prepare("SELECT place_id, parent_id, inherit_things, archived FROM roam_places")
                .map_err(|e| KernelError::Storage(format!("move_roam_place scan: {e}")))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)? != 0,
                        r.get::<_, i64>(3)? != 0,
                    ))
                })
                .map_err(|e| KernelError::Storage(format!("move_roam_place query: {e}")))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| KernelError::Storage(format!("move_roam_place row: {e}")))?;
            let mut map = BTreeMap::new();
            let mut archived = BTreeSet::new();
            for (id, parent, inherit, is_archived) in rows {
                if is_archived {
                    archived.insert(id.clone());
                }
                map.insert(id, (parent, inherit));
            }
            (map, archived)
        };
        let old_parent_id = places_map
            .get(place_id)
            .ok_or_else(|| KernelError::Storage(format!("Unknown place: {place_id}")))?
            .0
            .clone();
        if !places_map.contains_key(target_parent_id) {
            return Err(KernelError::Storage(format!(
                "Unknown target parent place: {target_parent_id}"
            )));
        }
        if archived_ids.contains(place_id) {
            return Err(KernelError::Storage(
                "Cannot move an archived Place; restore it first".to_owned(),
            ));
        }
        if archived_ids.contains(target_parent_id) {
            return Err(KernelError::Storage(
                "Cannot move a Place under an archived parent".to_owned(),
            ));
        }
        let mut subtree = BTreeSet::new();
        subtree.insert(place_id.to_owned());
        loop {
            let before = subtree.len();
            for (id, (parent, _)) in &places_map {
                if let Some(p) = parent
                    && subtree.contains(p)
                {
                    subtree.insert(id.clone());
                }
            }
            if subtree.len() == before {
                break;
            }
        }
        if subtree.contains(target_parent_id) {
            return Err(KernelError::Storage(
                "Cannot move a Place into itself or one of its descendants".to_owned(),
            ));
        }
        let thing_rows: Vec<RoamThingRow> = {
            let mut stmt = tx
                .prepare(
                    "SELECT place_id, kind_u8, inherit_mode_u8, title FROM roam_things WHERE is_config = 1 AND thing_id NOT LIKE 'plugin:%'",
                )
                .map_err(|e| KernelError::Storage(format!("move_roam_place things: {e}")))?;
            stmt.query_map([], |r| {
                Ok(RoamThingRow {
                    place_id: r.get::<_, String>(0)?,
                    kind_u8: r.get::<_, u8>(1)?,
                    mode_u8: r.get::<_, u8>(2)?,
                    title: r.get::<_, String>(3)?,
                })
            })
            .map_err(|e| KernelError::Storage(format!("move_roam_place things q: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| KernelError::Storage(format!("move_roam_place things r: {e}")))?
        };
        // A Thing is lost when the place inherits its `(kind, title)` key before
        // the move, but not after the move. A Thing that the target replaces with
        // the same key is not reported. The preview covers only the moved place,
        // not its descendants.
        let before_keys =
            inherited_thing_keys(&places_map, &thing_rows, place_id, old_parent_id.as_deref());
        let after_keys =
            inherited_thing_keys(&places_map, &thing_rows, place_id, Some(target_parent_id));
        let lost_inherited_things: Vec<String> = before_keys
            .difference(&after_keys)
            .map(|(_, title)| title.clone())
            .collect();
        let lost_principals_count: usize = match old_parent_id.as_deref() {
            Some(old_p) if old_p != target_parent_id => tx
                .query_row(
                    "SELECT COUNT(*) FROM roam_place_roles old_r
                     WHERE old_r.place_id = ?1
                       AND old_r.role_u8 > 0
                       AND NOT EXISTS (
                           SELECT 1 FROM roam_place_roles new_r
                           WHERE new_r.place_id = ?2
                             AND new_r.principal_id = old_r.principal_id
                             AND new_r.role_u8 > 0
                       )
                       AND NOT EXISTS (
                           SELECT 1 FROM roam_place_roles self_r
                           WHERE self_r.place_id = ?3
                             AND self_r.principal_id = old_r.principal_id
                             AND self_r.role_u8 > 0
                       )",
                    params![old_p, target_parent_id, place_id],
                    |r| r.get::<_, i64>(0),
                )
                .map(|c| c.max(0) as usize)
                .unwrap_or(0),
            _ => 0,
        };
        let moved = !dry_run;
        if moved {
            tx.execute(
                "UPDATE roam_places SET parent_id = ?2, updated_ns = ?3 WHERE place_id = ?1",
                params![place_id, target_parent_id, now_ns],
            )
            .map_err(|e| KernelError::Storage(format!("move_roam_place update: {e}")))?;
        }
        tx.commit()
            .map_err(|e| KernelError::Storage(format!("move_roam_place commit: {e}")))?;
        Ok(RoamPlaceMoveResp {
            place_id: place_id.to_owned(),
            old_parent_id,
            target_parent_id: target_parent_id.to_owned(),
            moved,
            subtree_size: subtree.len(),
            lost_inherited_things,
            lost_principals_count,
        })
    }

    /// Reads persisted Roam plugin enable/disable overrides stored inside `roam_things`.
    pub fn get_roam_plugin_overrides(&self) -> Result<BTreeMap<String, bool>, KernelError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| KernelError::Storage("lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT thing_id, payload_json FROM roam_things WHERE thing_id LIKE 'plugin:%'",
            )
            .map_err(|e| KernelError::Storage(format!("get_roam_plugin_overrides prepare: {e}")))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| KernelError::Storage(format!("get_roam_plugin_overrides query: {e}")))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (thing_id, payload_json) = row
                .map_err(|e| KernelError::Storage(format!("get_roam_plugin_overrides row: {e}")))?;
            if let Some(name) = thing_id.strip_prefix("plugin:")
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&payload_json)
                && let Some(enabled) = v.get("enabled").and_then(serde_json::Value::as_bool)
            {
                out.insert(name.to_owned(), enabled);
            }
        }
        Ok(out)
    }

    /// Persists one Roam plugin enable/disable override inside `roam_things` (`STRICT` v12).
    pub fn set_roam_plugin_override(
        &self,
        plugin_name: &str,
        enabled: bool,
        now_ns: i64,
    ) -> Result<(), KernelError> {
        self.upsert_roam_thing(
            &RoamThingDto {
                thing_id: format!("plugin:{plugin_name}"),
                place_id: "global".to_owned(),
                kind: RoamThingKind::SessionDefaults,
                inherit_mode: RoamInheritMode::OverrideHere,
                title: format!("plugin:{plugin_name}"),
                payload_json: serde_json::json!({ "enabled": enabled }).to_string(),
                updated_ns: now_ns,
            },
            now_ns,
        )
    }
}
