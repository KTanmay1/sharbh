//! Diff review controller, risk-tier sorting, hunk accept/reject/undo, and
//! PTC trace decision/rollback methods for [`SharbhDesktopView`]
//! (`design/reliability.md` Phase 3 Slice 3).

use crate::daemon::{DesktopLiveAction, DesktopLiveResult};
use crate::gpui::state::{parse_unified_diff_with_headers, truncate_utf8_bytes};
use crate::gpui_app::{MAX_WORKTREE_DIFF_BYTES, SharbhDesktopView};
use srx_kit::{
    DiffReviewController, DiffScopeMode, PartRegion, ReviewHunkEntry, SurfaceError, UiIntent,
};
use srx_proto::{ChangeId, WorktreeApplyPatchReq, WorktreeDiffReq};

fn is_safe_diff_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 128
        && session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn read_regular_diff_capped(
    path: &std::path::Path,
    cap: usize,
    label: &str,
) -> Option<(Vec<u8>, bool)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let limit = u64::try_from(cap.saturating_add(1)).ok()?;
    let bytes = srx_sys::read_regular_file_capped(path, limit, label).ok()?;
    let truncated = bytes.len() > cap;
    let slice = if truncated { &bytes[..cap] } else { &bytes };
    Some((slice.to_vec(), truncated))
}

fn list_restore_point_diffs(
    state_dir: &std::path::Path,
    session_id: &str,
) -> Vec<std::path::PathBuf> {
    let dir = state_dir.join("restore-points");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let prefix = format!("{session_id}-");
    let mut rows: Vec<(std::time::SystemTime, String, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) || !name.ends_with(".diff") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        rows.push((mtime, name, path));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    rows.into_iter().map(|(_, _, path)| path).collect()
}

fn read_cuj1_patch_diff(state_dir: &std::path::Path, session_id: &str) -> Option<(String, bool)> {
    let path = state_dir.join("cuj1").join(session_id).join("patch.diff");
    let (bytes, truncated) =
        read_regular_diff_capped(&path, MAX_WORKTREE_DIFF_BYTES, "cuj1-patch-diff")?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (!text.trim().is_empty()).then_some((text, truncated))
}

fn read_restore_point_diffs(
    state_dir: &std::path::Path,
    session_id: &str,
    newest_only: bool,
) -> Option<(String, bool)> {
    let paths = list_restore_point_diffs(state_dir, session_id);
    if paths.is_empty() {
        return None;
    }
    if newest_only {
        let latest = paths.last()?;
        let (bytes, truncated) =
            read_regular_diff_capped(latest, MAX_WORKTREE_DIFF_BYTES, "restore-point-diff")?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        return (!text.trim().is_empty()).then_some((text, truncated));
    }
    let mut combined = String::new();
    let mut truncated = false;
    for path in paths {
        let remaining = MAX_WORKTREE_DIFF_BYTES.saturating_sub(combined.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Some((bytes, file_trunc)) =
            read_regular_diff_capped(&path, remaining, "restore-point-diff")
        else {
            continue;
        };
        let piece = String::from_utf8_lossy(&bytes);
        if piece.trim().is_empty() {
            continue;
        }
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&piece);
        if file_trunc {
            truncated = true;
            break;
        }
    }
    (!combined.trim().is_empty()).then_some((combined, truncated))
}

pub(crate) fn read_cuj1_session_diff_bytes(
    state_dir: &std::path::Path,
    session_id: &str,
    scope: DiffScopeMode,
) -> Option<(String, bool)> {
    if !is_safe_diff_session_id(session_id) {
        return None;
    }
    match scope {
        DiffScopeMode::LastTurnOnly => read_cuj1_patch_diff(state_dir, session_id)
            .or_else(|| read_restore_point_diffs(state_dir, session_id, true)),
        DiffScopeMode::CumulativeUnreviewed => {
            read_restore_point_diffs(state_dir, session_id, false)
                .or_else(|| read_cuj1_patch_diff(state_dir, session_id))
        }
    }
}

impl SharbhDesktopView {
    pub(crate) fn active_worktree_id(&self) -> Option<String> {
        self.selected_worktree.clone().or_else(|| {
            self.shell
                .live_state()
                .worktrees
                .first()
                .map(|w| w.id.clone())
        })
    }

    fn apply_worktree_patch_via_daemon(
        &mut self,
        patch_utf8: String,
        cached: bool,
        reverse: bool,
    ) -> Result<(), SurfaceError> {
        if self.shell.daemon_state_dir().is_none() {
            return Ok(());
        }
        let Some(id) = self.active_worktree_id() else {
            return Ok(());
        };
        let res = self
            .shell
            .dispatch_live_action(DesktopLiveAction::WorktreeApplyPatch(
                WorktreeApplyPatchReq {
                    id,
                    patch_utf8,
                    cached,
                    reverse,
                    session_id: None,
                },
            ))?;
        match res {
            DesktopLiveResult::WorktreePatchApplied(_) => Ok(()),
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response for patch apply".to_owned(),
            )),
        }
    }

    fn format_hunk_patch(&self, hunk: &ReviewHunkEntry) -> String {
        let default_old = format!("--- a/{}", hunk.path);
        let default_new = format!("+++ b/{}", hunk.path);
        let (old_hdr, new_hdr) = self
            .hunk_headers
            .get(&hunk.change_id.0)
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .unwrap_or((default_old.as_str(), default_new.as_str()));
        let mut patch = format!("{old_hdr}\n{new_hdr}\n{}", hunk.text);
        if !patch.ends_with('\n') {
            patch.push('\n');
        }
        patch
    }

    /// Sorts unified diff sections by security risk tier before applying `max_bytes`.
    pub fn sort_diff_by_risk_manifest(diff_text: &str, max_bytes: usize) -> (String, usize) {
        if !diff_text.starts_with("diff --git ") && !diff_text.contains("\ndiff --git ") {
            let truncated = truncate_utf8_bytes(diff_text, max_bytes);
            let dropped = usize::from(truncated.len() < diff_text.len());
            return (truncated.to_owned(), dropped);
        }
        let mut sections: Vec<(u8, usize, &str)> = Vec::new();
        let mut start = 0usize;
        let mut idx = 0usize;
        for (byte_pos, _) in diff_text.match_indices("\ndiff --git ") {
            let sec = &diff_text[start..=byte_pos];
            if !sec.trim().is_empty() {
                sections.push((Self::diff_section_risk_tier(sec), idx, sec));
                idx += 1;
            }
            start = byte_pos + 1;
        }
        let tail = &diff_text[start..];
        if !tail.trim().is_empty() {
            sections.push((Self::diff_section_risk_tier(tail), idx, tail));
        }
        sections.sort_by_key(|(tier, orig, _)| (*tier, *orig));

        let mut out = String::with_capacity(diff_text.len().min(max_bytes));
        let mut dropped = 0usize;
        for (_, _, sec) in sections {
            if out.len().saturating_add(sec.len()) <= max_bytes {
                out.push_str(sec);
            } else if out.is_empty() {
                out.push_str(truncate_utf8_bytes(sec, max_bytes));
                dropped += 1;
            } else {
                dropped += 1;
            }
        }
        (out, dropped)
    }

    fn diff_section_risk_tier(section: &str) -> u8 {
        let header = section.lines().next().unwrap_or("");
        let path = header
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches("b/")
            .to_ascii_lowercase();
        if path.ends_with("cargo.lock")
            || path.ends_with("package-lock.json")
            || path.ends_with("pnpm-lock.yaml")
            || path.ends_with("yarn.lock")
            || path.ends_with(".min.js")
            || path.ends_with(".svg")
            || path.contains("generated/")
        {
            return 3;
        }
        if path.contains("auth")
            || path.contains("policy")
            || path.contains("cedar")
            || path.contains("crypto")
            || path.contains("identity")
            || path.contains("sandbox")
            || path.contains("security")
            || path.contains("secret")
            || path.contains("proto")
            || path.contains("kernel")
            || path.contains("ddl")
            || path.contains("migration")
            || path.ends_with("cargo.toml")
        {
            return 0;
        }
        if path.ends_with(".rs")
            || path.ends_with(".swift")
            || path.ends_with(".kt")
            || path.ends_with(".ts")
            || path.ends_with(".tsx")
            || path.ends_with(".go")
            || path.ends_with(".c")
            || path.ends_with(".h")
            || path.ends_with(".sql")
        {
            return 1;
        }
        2
    }

    /// Loads unified diff text into `shell.diff_review` and returns the hunk count.
    pub fn load_unified_diff(&mut self, diff_text: &str) -> usize {
        let (bounded, dropped_files) =
            Self::sort_diff_by_risk_manifest(diff_text, MAX_WORKTREE_DIFF_BYTES);
        let (hunks, headers, parser_truncated) = parse_unified_diff_with_headers(&bounded);
        let count = hunks.len();
        if let Some((turn_id, title)) = self.oc.latest_prompt_turn() {
            let wt_id = self.selected_worktree.clone();
            for hunk in &hunks {
                if self.oc.provenance_for(&hunk.change_id).is_none() {
                    self.oc.record_provenance(
                        hunk.change_id,
                        turn_id,
                        title.clone(),
                        wt_id.clone(),
                    );
                }
            }
        }
        self.shell.diff_review.hunks = hunks;
        self.hunk_headers = headers;
        self.diff_truncated = dropped_files > 0 || parser_truncated;
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = if self.diff_truncated {
            format!(
                "Loaded {count} diff hunks (truncated; {dropped_files} low-risk file(s) deferred)."
            )
        } else {
            format!("Loaded {count} diff hunks.")
        };
        count
    }

    /// Loads live unified diff text for the active session (`cuj1/<sid>/patch.diff` or
    /// `restore-points/<sid>-*.diff` according to `shell.diff_review.scope`), falling back
    /// to the selected worktree diff when available, or clearing stale hunks cleanly.
    pub fn load_active_session_diff(&mut self) -> Result<usize, SurfaceError> {
        if let (Some(sd), Some(sid)) = (
            self.shell.daemon_state_dir(),
            self.oc.active_session_id.as_deref(),
        ) && let Some((raw, truncated)) =
            read_cuj1_session_diff_bytes(&sd, sid, self.shell.diff_review.scope)
        {
            let count = self.load_unified_diff(&raw);
            self.diff_truncated |= truncated;
            if self.diff_truncated {
                self.status_message = format!("Loaded {count} diff hunks (truncated).");
            }
            return Ok(count);
        }
        if self.active_worktree_id().is_some() {
            return self.load_selected_worktree_diff_via_daemon(false);
        }
        self.shell.diff_review.hunks.clear();
        self.hunk_headers.clear();
        self.diff_truncated = false;
        self.last_rejected_patches.clear();
        self.selected_hunk_index = 0;
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = "No changes found for active session.".to_owned();
        Ok(0)
    }

    /// Loads `git diff` from the selected worktree path (read-only, hardened config).
    pub fn load_selected_worktree_diff(&mut self) -> Result<usize, SurfaceError> {
        self.load_selected_worktree_diff_via_daemon(false)
    }

    /// Loads a read-only unified diff (`working tree` or `staged`) over live `srxd` `CMD_WORKTREE_DIFF`.
    pub fn load_selected_worktree_diff_via_daemon(
        &mut self,
        cached: bool,
    ) -> Result<usize, SurfaceError> {
        let wt_id = self
            .selected_worktree
            .clone()
            .or_else(|| {
                self.shell
                    .live_state()
                    .worktrees
                    .first()
                    .map(|w| w.id.clone())
            })
            .ok_or_else(|| SurfaceError::Platform("no worktree available for diff".to_owned()))?;
        let result = self
            .shell
            .dispatch_live_action(DesktopLiveAction::WorktreeDiff(WorktreeDiffReq {
                id: wt_id,
                cached,
            }))?;
        match result {
            DesktopLiveResult::WorktreeDiff(resp) => {
                let count = self.load_unified_diff(&resp.diff_utf8);
                self.diff_truncated |= resp.truncated;
                let kind = if cached { "staged" } else { "working tree" };
                let suffix = if self.diff_truncated {
                    ", truncated"
                } else {
                    ""
                };
                self.status_message = format!("Loaded {count} {kind} diff hunk(s){suffix}.");
                Ok(count)
            }
            _ => Err(SurfaceError::Platform(
                "unexpected daemon response".to_owned(),
            )),
        }
    }

    /// Toggles diff scope between `LastTurnOnly` and `CumulativeUnreviewed`.
    pub fn toggle_diff_scope(&mut self) -> DiffScopeMode {
        let current = self.shell.diff_review.scope;
        let next = match current {
            DiffScopeMode::LastTurnOnly => DiffScopeMode::CumulativeUnreviewed,
            DiffScopeMode::CumulativeUnreviewed => DiffScopeMode::LastTurnOnly,
        };
        match self.shell.dispatch_intent(UiIntent::SetDiffScope(next)) {
            Ok(_) => {
                let scope_msg = match next {
                    DiffScopeMode::LastTurnOnly => "Diff scope: Last Turn.".to_owned(),
                    DiffScopeMode::CumulativeUnreviewed => "Diff scope: All Unreviewed.".to_owned(),
                };
                self.status_message = scope_msg.clone();
                if self.shell.daemon_state_dir().is_some() {
                    let _ = self.load_active_session_diff();
                    self.status_message = scope_msg;
                }
                next
            }
            Err(_) => {
                self.status_message = "Read-only TV kiosk blocks diff scope changes.".to_owned();
                current
            }
        }
    }

    /// Moves diff hunk selection to the previous entry.
    pub fn select_prev_hunk(&mut self) {
        self.selected_hunk_index = self.selected_hunk_index.saturating_sub(1);
    }

    /// Moves diff hunk selection to the next entry.
    pub fn select_next_hunk(&mut self) {
        if self.selected_hunk_index + 1 < self.shell.diff_review.hunks.len() {
            self.selected_hunk_index += 1;
        }
    }

    /// Accepts, stages on Git when live, and removes the selected diff hunk (blocked in TV kiosk).
    pub fn accept_selected_hunk(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(hunk) = self
            .shell
            .diff_review
            .hunks
            .get(self.selected_hunk_index)
            .cloned()
        else {
            return Ok(());
        };
        let patch = self.format_hunk_patch(&hunk);
        self.apply_worktree_patch_via_daemon(patch, true, false)?;
        let removed = self
            .shell
            .diff_review
            .hunks
            .remove(self.selected_hunk_index);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.status_message = format!("Accepted hunk in {}.", removed.path);
        Ok(())
    }

    /// Rejects the selected agent hunk and reverse-applies it when live (`INV-SURF-17`).
    pub fn reject_selected_hunk(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(hunk) = self
            .shell
            .diff_review
            .hunks
            .get(self.selected_hunk_index)
            .cloned()
        else {
            return Ok(());
        };
        if hunk.is_human_edit {
            return Err(SurfaceError::Platform(
                "cannot reject human edit hunk".to_owned(),
            ));
        }
        let patch = self.format_hunk_patch(&hunk);
        self.apply_worktree_patch_via_daemon(patch, false, true)?;
        let removed = self
            .shell
            .diff_review
            .hunks
            .remove(self.selected_hunk_index);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.status_message = format!("Rejected hunk in {}.", removed.path);
        Ok(())
    }

    /// Accepts one pending diff hunk identified by `change_id` (blocked in TV kiosk mode).
    pub fn accept_diff_hunk(&mut self, change_id: ChangeId) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self
            .shell
            .diff_review
            .hunks
            .iter()
            .position(|h| h.change_id == change_id)
        else {
            return Ok(());
        };
        let hunk = self.shell.diff_review.hunks[pos].clone();
        if self.shell.daemon_state_dir().is_some() && self.active_worktree_id().is_some() {
            let patch = self.format_hunk_patch(&hunk);
            self.apply_worktree_patch_via_daemon(patch, true, false)?;
        }
        let removed = self.shell.diff_review.hunks.remove(pos);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = format!("Accepted hunk in {}.", removed.path);
        Ok(())
    }

    /// Rejects one pending agent hunk identified by `change_id` (`INV-SURF-17`, blocked in TV kiosk).
    pub fn reject_diff_hunk(&mut self, change_id: ChangeId) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(pos) = self
            .shell
            .diff_review
            .hunks
            .iter()
            .position(|h| h.change_id == change_id)
        else {
            return Ok(());
        };
        let hunk = self.shell.diff_review.hunks[pos].clone();
        if hunk.is_human_edit {
            return Err(SurfaceError::Platform(
                "cannot reject human edit hunk".to_owned(),
            ));
        }
        if self.shell.daemon_state_dir().is_some() && self.active_worktree_id().is_some() {
            let patch = self.format_hunk_patch(&hunk);
            self.apply_worktree_patch_via_daemon(patch, false, true)?;
        }
        let removed = self.shell.diff_review.hunks.remove(pos);
        self.hunk_headers.remove(&removed.change_id.0);
        if self.selected_hunk_index >= self.shell.diff_review.hunks.len()
            && self.selected_hunk_index > 0
        {
            self.selected_hunk_index -= 1;
        }
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.status_message = format!("Rejected hunk in {}.", removed.path);
        Ok(())
    }

    /// Rejects all agent hunks while preserving human edits (`INV-SURF-17`, blocked in TV kiosk).
    pub fn reject_all_agent_hunks(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let agent_patches: Vec<String> = self
            .shell
            .diff_review
            .hunks
            .iter()
            .filter(|h| !h.is_human_edit)
            .map(|h| self.format_hunk_patch(h))
            .collect();
        let mut applied_patches: Vec<String> = Vec::new();
        if self.shell.daemon_state_dir().is_some() && self.active_worktree_id().is_some() {
            for patch in agent_patches.iter().rev() {
                if let Err(err) = self.apply_worktree_patch_via_daemon(patch.clone(), false, true) {
                    for prev in applied_patches.iter().rev() {
                        let _ = self.apply_worktree_patch_via_daemon(prev.clone(), false, false);
                    }
                    return Err(err);
                }
                applied_patches.push(patch.clone());
            }
        }
        let _toast = self.shell.diff_review.reject_all()?;
        self.last_rejected_patches = applied_patches;
        self.selected_hunk_index = 0;
        self.status_message = "Rejected agent hunks. Human edits preserved.".to_owned();
        Ok(())
    }

    /// Restores the last rejected batch of agent hunks from the active undo toast.
    pub fn undo_reject_all(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(toast) = self.shell.diff_review.active_toast.clone() else {
            return Ok(());
        };
        if !self.last_rejected_patches.is_empty() {
            let patches = self.last_rejected_patches.clone();
            for patch in patches.iter().rev() {
                self.apply_worktree_patch_via_daemon(patch.clone(), false, false)?;
            }
            self.last_rejected_patches.clear();
        }
        self.shell.diff_review.restore_toast(toast.toast_id)?;
        self.status_message = "Restored rejected agent hunks.".to_owned();
        Ok(())
    }

    fn parse_desktop_ptc_session_id(raw: &str) -> Option<srx_proto::SessionId> {
        let trimmed = raw.trim();
        if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 16];
        let raw_bytes = trimmed.as_bytes();
        for (idx, slot) in out.iter_mut().enumerate() {
            let pair = core::str::from_utf8(&raw_bytes[idx * 2..idx * 2 + 2]).ok()?;
            *slot = u8::from_str_radix(pair, 16).ok()?;
        }
        (out != [0u8; 16]).then_some(srx_proto::SessionId(out))
    }

    fn resolve_ptc_session_id(&self) -> Option<srx_proto::SessionId> {
        self.shell
            .ptc_trace
            .as_ref()
            .and_then(|vm| vm.rollback_action.as_ref())
            .map(|act| act.session_id)
            .filter(|s| s.0 != [0u8; 16])
            .or_else(|| {
                self.oc
                    .active_session_id
                    .as_deref()
                    .and_then(Self::parse_desktop_ptc_session_id)
            })
            .or_else(|| {
                self.selected_session
                    .as_deref()
                    .and_then(Self::parse_desktop_ptc_session_id)
            })
    }

    /// Approves or denies a suspended `Code Mode` checkpoint (`CMD_PTC_RESUME`, `0x0331`).
    ///
    /// Keeps the pending approval banner intact when offline or on `TvKiosk`.
    pub fn ptc_resume_decision(&mut self, approved: bool) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self
            .shell
            .ptc_trace
            .as_ref()
            .is_some_and(srx_kit::PtcTraceViewModel::can_approve)
        {
            return Err(SurfaceError::Platform(
                "No pending Code Mode approval.".to_owned(),
            ));
        }
        let sid = self
            .resolve_ptc_session_id()
            .ok_or_else(|| SurfaceError::Platform("Missing Code Mode session_id.".to_owned()))?;
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "Daemon not connected; approval stays pending.".to_owned(),
            ));
        };
        let req = self
            .shell
            .take_ptc_resume_request(sid, approved)
            .ok_or_else(|| SurfaceError::Platform("No pending Code Mode approval.".to_owned()))?;
        let rep = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).ptc_resume(&req)?;
        self.shell.apply_ptc_run_rep(&rep);
        let badge = self
            .shell
            .ptc_trace
            .as_ref()
            .map_or("OK", |vm| vm.status_pill.badge_text.as_str());
        self.status_message = format!("Code Mode resume finished: {badge}.");
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.mark_region_dirty(PartRegion::TopBar);
        Ok(())
    }

    /// Rolls back the active `Code Mode` mutating turn (`CMD_PTC_ROLLBACK`, `0x033D`).
    ///
    /// Keeps the rollback handle and `UndoToast` intact when offline or on `TvKiosk`.
    pub fn ptc_rollback_last(&mut self) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self
            .shell
            .ptc_trace
            .as_ref()
            .is_some_and(srx_kit::PtcTraceViewModel::can_rollback)
        {
            return Err(SurfaceError::Platform(
                "No reversible Code Mode rollback handle.".to_owned(),
            ));
        }
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform(
                "Daemon not connected; rollback handle kept.".to_owned(),
            ));
        };
        let req = self.shell.take_ptc_rollback_request().ok_or_else(|| {
            SurfaceError::Platform("No reversible Code Mode rollback handle.".to_owned())
        })?;
        let rep = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).ptc_rollback(&req)?;
        self.status_message = format!(
            "Rolled back {} Code Mode path(s).",
            rep.rolled_back_paths.len()
        );
        self.mark_region_dirty(PartRegion::DiffDrawer);
        self.mark_region_dirty(PartRegion::TopBar);
        Ok(())
    }

    /// Loads one spilled `CAS` step output preview (`CMD_PTC_READ_SPAN`, `0x033E`).
    pub fn ptc_load_step_span(&mut self, step_index: u32) -> Result<(), SurfaceError> {
        if self.shell.is_kiosk_tv() {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let sid = self
            .resolve_ptc_session_id()
            .ok_or_else(|| SurfaceError::Platform("Missing Code Mode session_id.".to_owned()))?;
        let req = self
            .shell
            .build_ptc_read_span_request(sid, step_index)
            .ok_or_else(|| {
                SurfaceError::Platform("Step has no spilled CAS output slot.".to_owned())
            })?;
        let Some(dir) = self.shell.daemon_state_dir() else {
            return Err(SurfaceError::Platform("Daemon not connected.".to_owned()));
        };
        let rep = crate::daemon::UiDaemonBridge::new(dir.to_path_buf()).ptc_read_span(&req)?;
        self.shell
            .apply_ptc_cas_span(req.slot_id, &rep.data_utf8, !rep.eof);
        self.status_message = format!(
            "Loaded span for step #{step_index} ({} B).",
            rep.data_utf8.len()
        );
        self.mark_region_dirty(PartRegion::DiffDrawer);
        Ok(())
    }
}
