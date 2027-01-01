//! Read-only ten-foot TV kiosk wallboard presenter (`INV-SURF-10`, `INV-SURF-11`, `VER-SURF-49`).

use crate::gpui::assets::icon;
use crate::gpui::tokens::{morph_card_radius_px, morph_chip_radius_px, rgba8, surface_divider_ref};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_kit::{
    NormalizedTileGrid, SafeViewportRect, TV_OVERSCAN_PERCENT, TvSanitizedView, overscan_safe_rect,
};
use srx_proto::GateStatus;

/// Maximum refresh rate in Hz allowed on read-only TV kiosk wallboards (`INV-SURF-10`).
pub const TV_KIOSK_MAX_HZ: u32 = 2;
/// Polling interval in milliseconds matching [`TV_KIOSK_MAX_HZ`] (`2 Hz`).
pub const TV_KIOSK_POLL_MS: u64 = 500;

/// Sanitized read-only snapshot for one tile on the canonical 2x2 TV wallboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvWallboardTileSnapshot {
    pub tile_id: u64,
    pub row: u8,
    pub col: u8,
    pub title: String,
    pub status_badge: String,
    pub metric_line: String,
    pub detail_line: String,
    pub stale: bool,
    pub focused: bool,
}

/// Complete sanitized render model for the read-only TV kiosk wallboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvWallboardModel {
    pub safe_rect: SafeViewportRect,
    pub oled_offset: (i8, i8),
    pub overscan_pct: u8,
    pub stale: bool,
    pub active_tile: u64,
    pub tiles: Vec<TvWallboardTileSnapshot>,
}

fn sanitize_line(raw: impl Into<String>, disconnected_secs: u64) -> String {
    TvSanitizedView::new(
        "wallboard",
        raw,
        TV_OVERSCAN_PERCENT as u8,
        disconnected_secs,
        None,
    )
    .status_badge
}

/// Builds a secret-redacted, overscan-safe 2x2 TV wallboard model from live shell state.
pub fn build_tv_wallboard_model(
    view: &SharbhDesktopView,
    screen_w: u32,
    screen_h: u32,
    disconnected_secs: u64,
    minute_tick: u64,
) -> TvWallboardModel {
    let safe_rect = overscan_safe_rect(screen_w, screen_h);
    let oled_offset = NormalizedTileGrid::oled_shift_px(minute_tick);
    let active_tile = view.shell.tv_focus.unwrap_or(1);
    let live = view.shell.live_state();

    let worktree_count = live.worktrees.len();
    let active_runs = live.runs.iter().filter(|r| r.status == "active").count();
    let total_runs = live.runs.len();
    let pending_approvals = live
        .approvals
        .iter()
        .filter(|a| a.status == "pending")
        .count();
    let open_gates = live
        .gates
        .iter()
        .filter(|g| g.status == GateStatus::Open)
        .count();
    let sessions_count = live.sessions.len();
    let plan_count = view.plan_items.len();

    let mut tiles = Vec::with_capacity(view.shell.tv_grid.tiles.len());
    let mut any_stale = false;
    for slot in &view.shell.tv_grid.tiles {
        let (raw_title, raw_badge, raw_metric, raw_detail) = match slot.id {
            1 => (
                "Worktrees",
                if worktree_count > 0 { "ACTIVE" } else { "IDLE" },
                format!("{worktree_count} worktrees"),
                live.worktrees
                    .first()
                    .map(|w| format!("branch {} · {}", w.branch, w.id))
                    .unwrap_or_else(|| "No active worktree".to_owned()),
            ),
            2 => (
                "Runs & Plan",
                if active_runs > 0 { "RUNNING" } else { "READY" },
                format!("{active_runs} active / {total_runs} runs"),
                if view.outliner.graph_status.is_some() {
                    format!(
                        "{plan_count} plan · {} tasks · read-only",
                        view.outliner.open_task_count
                    )
                } else {
                    format!("{plan_count} plan items · Graph Dormant · read-only")
                },
            ),
            3 => (
                "Safety & Approvals",
                if pending_approvals > 0 || open_gates > 0 {
                    "PENDING"
                } else {
                    "CLEAR"
                },
                format!("{pending_approvals} pending · {open_gates} gates"),
                view.shell
                    .ptc_status_pill()
                    .map(|pill| pill.badge_text.clone())
                    .unwrap_or_else(|| "Approve on desktop or phone only".to_owned()),
            ),
            _ => {
                let (badge, detail) = if !live.connected {
                    (
                        "OFFLINE",
                        format!("Theme {} · safe view", view.shell.theme_ref().slug()),
                    )
                } else if view.settings_desk.model.show_byo_quota_telemetry {
                    let sys_now_ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .and_then(|d| i64::try_from(d.as_nanos()).ok())
                        .unwrap_or(0);
                    let latest_updated_ns = live
                        .quota_summary
                        .iter()
                        .flat_map(|q| q.windows.iter().map(|w| w.updated_ns))
                        .chain(
                            live.pool_status
                                .iter()
                                .flat_map(|p| p.accounts.iter().map(|a| a.updated_ns)),
                        )
                        .max()
                        .unwrap_or(0);
                    let now_ns = sys_now_ns.max(latest_updated_ns);
                    let exhausted = live.pool_status.as_ref().and_then(|pool| {
                        crate::gpui::palette::pool_exhaustion_summary(
                            pool,
                            live.quota_summary.as_ref(),
                            now_ns,
                        )
                    });
                    if let Some(msg) = exhausted {
                        ("QUOTA ALERT", format!("{msg} · safe view"))
                    } else if let Some(q) = live.quota_summary.as_ref() {
                        if q.quarantined_accounts > 0 {
                            (
                                "QUOTA ALERT",
                                format!(
                                    "{} quarantined / {} draining · safe view",
                                    q.quarantined_accounts, q.draining_accounts
                                ),
                            )
                        } else if let Some(w) = srx_proto::select_active_quota_window(q) {
                            let pct_part = if srx_proto::is_quota_window_expired(w, now_ns) {
                                "reset".to_owned()
                            } else {
                                match (w.remaining_requests, w.limit_requests) {
                                    (Some(rem), Some(lim)) if lim > 0 => {
                                        let pct = (rem.saturating_mul(100)) / lim;
                                        format!("{pct}% left")
                                    }
                                    _ => match (w.remaining_tokens, w.limit_tokens) {
                                        (Some(rem), Some(lim)) if lim > 0 => {
                                            let pct = (rem.saturating_mul(100)) / lim;
                                            format!("{pct}% tok")
                                        }
                                        _ => "tracking".to_owned(),
                                    },
                                }
                            };
                            (
                                "LIVE",
                                format!(
                                    "Quota: {}/{} {pct_part} · safe view",
                                    w.provider, w.handle_label
                                ),
                            )
                        } else {
                            (
                                "LIVE",
                                format!("Theme {} · safe view", view.shell.theme_ref().slug()),
                            )
                        }
                    } else {
                        (
                            "LIVE",
                            format!("Theme {} · safe view", view.shell.theme_ref().slug()),
                        )
                    }
                } else {
                    (
                        "LIVE",
                        format!("Theme {} · safe view", view.shell.theme_ref().slug()),
                    )
                };
                (
                    "Daemon & Health",
                    badge,
                    format!("{sessions_count} sessions · {TV_KIOSK_MAX_HZ} Hz"),
                    detail,
                )
            }
        };
        let sanitized = TvSanitizedView::new(
            raw_title,
            raw_badge,
            TV_OVERSCAN_PERCENT as u8,
            disconnected_secs,
            None,
        );
        any_stale |= sanitized.stale;
        let metric_line = if sanitized.stale {
            "Disconnected".to_owned()
        } else {
            sanitize_line(raw_metric, disconnected_secs)
        };
        let detail_line = if sanitized.stale {
            format!("Last sync > 60s ago ({disconnected_secs}s)")
        } else {
            sanitize_line(raw_detail, disconnected_secs)
        };
        tiles.push(TvWallboardTileSnapshot {
            tile_id: slot.id,
            row: slot.row,
            col: slot.col,
            title: sanitized.title,
            status_badge: sanitized.status_badge,
            metric_line,
            detail_line,
            stale: sanitized.stale,
            focused: slot.id == active_tile,
        });
    }

    TvWallboardModel {
        safe_rect,
        oled_offset,
        overscan_pct: TV_OVERSCAN_PERCENT as u8,
        stale: any_stale,
        active_tile,
        tiles,
    }
}

/// Clamps TV wallboard viewport pixel dimensions before `u32` conversion, guarding non-finite inputs (`#1062`).
#[must_use]
pub(crate) fn sanitize_tv_viewport_px(window_size_px: (f32, f32)) -> (u32, u32) {
    let w = if window_size_px.0.is_finite() && window_size_px.0 > 0.0 {
        window_size_px.0.clamp(640.0, 16_384.0) as u32
    } else {
        640
    };
    let h = if window_size_px.1.is_finite() && window_size_px.1 > 0.0 {
        window_size_px.1.clamp(360.0, 16_384.0) as u32
    } else {
        360
    };
    (w, h)
}

/// Renders the dedicated read-only ten-foot TV kiosk wallboard (`INV-SURF-10`).
pub fn render_tv_wallboard(
    view: &SharbhDesktopView,
    window_size_px: (f32, f32),
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let chrome = view.shell.active_palette();
    let chrome = chrome.chrome();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let chip_r = morph_chip_radius_px(intent);
    let (screen_w, screen_h) = sanitize_tv_viewport_px(window_size_px);
    let model = build_tv_wallboard_model(
        view,
        screen_w,
        screen_h,
        view.tv_disconnected_secs,
        view.tv_minute_tick,
    );

    let safe_x = model.safe_rect.x as f32;
    let safe_y = model.safe_rect.y as f32;
    let oled_x = f32::from(model.oled_offset.0);
    let oled_y = f32::from(model.oled_offset.1);

    let header = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .pb_4()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(icon("sharbh-mark", 24.0, chrome.fg_primary))
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_primary))
                        .child("Sharbh Wallboard"),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .when(model.stale, |el| {
                    el.child(
                        div()
                            .id("tv-wallboard-stale-pill")
                            .px_3()
                            .py_1()
                            .rounded(px(chip_r))
                            .border_1()
                            .border_color(rgba8(border))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_muted))
                            .child("STALE"),
                    )
                })
                .child(
                    div()
                        .px_3()
                        .py_1()
                        .rounded(px(chip_r))
                        .border_1()
                        .border_color(rgba8(border))
                        .bg(rgba8(chrome.bg_elevated))
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(chrome.fg_secondary))
                        .child(format!("READ-ONLY · {TV_KIOSK_MAX_HZ} Hz")),
                ),
        );

    let render_tile = |tile: &TvWallboardTileSnapshot, cx: &mut Context<'_, SharbhDesktopView>| {
        let tile_id = tile.tile_id;
        let focused = tile.focused;
        let badge_fg = if tile.stale {
            chrome.fg_muted
        } else if tile.status_badge == "QUOTA ALERT" {
            chrome.status_fail
        } else if tile.status_badge == "PENDING" {
            chrome.status_warn
        } else {
            chrome.status_pass
        };
        div()
            .id(SharedString::from(format!("tv-tile-{tile_id}")))
            .debug_selector(move || format!("tv-tile-{tile_id}"))
            .flex()
            .flex_col()
            .justify_between()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .p_5()
            .rounded(px(card_r))
            .bg(rgba8(chrome.bg_elevated))
            .border_2()
            .border_color(rgba8(if focused { chrome.focus_ring } else { border }))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                let _ = this.focus_tv_tile(tile_id);
                cx.notify();
            }))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(chrome.fg_primary))
                            .child(tile.title.clone()),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_1()
                            .rounded(px(chip_r))
                            .bg(rgba8(chrome.bg_recessed))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(badge_fg))
                            .child(tile.status_badge.clone()),
                    ),
            )
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(if tile.stale {
                        chrome.fg_muted
                    } else {
                        chrome.fg_primary
                    }))
                    .child(tile.metric_line.clone()),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(tile.detail_line.clone()),
            )
    };

    let mut top_row = div().flex().flex_row().flex_1().min_h_0().gap_4();
    let mut bottom_row = div().flex().flex_row().flex_1().min_h_0().gap_4();
    for tile in &model.tiles {
        if tile.row == 0 {
            top_row = top_row.child(render_tile(tile, cx));
        } else {
            bottom_row = bottom_row.child(render_tile(tile, cx));
        }
    }

    let footer = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .pt_4()
        .text_xs()
        .text_color(rgba8(chrome.fg_muted))
        .child("Arrow Keys: Navigate Tiles · Read-Only Kiosk (INV-SURF-10)")
        .child(format!(
            "Tile {} · Overscan {}%",
            model.active_tile, model.overscan_pct
        ));

    div()
        .id("tv-wallboard-safe-frame")
        .debug_selector(|| "tv-wallboard-safe-frame".to_owned())
        .flex()
        .flex_col()
        .size_full()
        .bg(rgba8(chrome.bg_canvas))
        .text_color(rgba8(chrome.fg_primary))
        .pl(px((safe_x + oled_x).max(0.0)))
        .pr(px((safe_x - oled_x).max(0.0)))
        .pt(px((safe_y + oled_y).max(0.0)))
        .pb(px((safe_y - oled_y).max(0.0)))
        .child(header)
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .gap_4()
                .child(top_row)
                .child(bottom_row),
        )
        .child(footer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_icons::theme::ThemeId;
    use srx_kit::{DpadDir, SurfaceError};

    #[test]
    fn tv_wallboard_enforces_overscan_oled_shift_stale_and_secret_redaction() {
        let view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);

        let fresh = build_tv_wallboard_model(&view, 1920, 1080, 0, 5);
        assert_eq!(fresh.safe_rect.x, 96);
        assert_eq!(fresh.safe_rect.y, 54);
        assert_eq!(fresh.safe_rect.width, 1728);
        assert_eq!(fresh.safe_rect.height, 972);
        assert_eq!(fresh.overscan_pct, 5);
        assert!(!fresh.stale);
        assert_eq!(fresh.tiles.len(), 4);
        assert_eq!(fresh.oled_offset, NormalizedTileGrid::oled_shift_px(5));

        let stale = build_tv_wallboard_model(&view, 1920, 1080, 61, 8);
        assert!(stale.stale);
        assert!(stale.tiles.iter().all(|t| t.status_badge == "STALE"));
        assert!(stale.tiles.iter().all(|t| t.metric_line == "Disconnected"));

        let redacted = sanitize_line("token=ghp_123456789012345678901234567890123456\x1b[31m", 0);
        assert!(!redacted.contains("ghp_123456789012345678901234567890123456"));
        assert!(!redacted.contains('\x1b'));
    }

    #[test]
    fn tv_wallboard_dpad_navigation_and_read_only_isolation() {
        let mut view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
        assert_eq!(view.shell.tv_focus, Some(1));
        assert_eq!(view.navigate_tv_dpad(DpadDir::Right), Some(2));
        assert_eq!(view.navigate_tv_dpad(DpadDir::Down), Some(4));
        assert_eq!(view.navigate_tv_dpad(DpadDir::Left), Some(3));
        assert_eq!(view.navigate_tv_dpad(DpadDir::Up), Some(1));

        assert!(view.handle_key_input_full("right", None, false, false, false, false));
        assert_eq!(view.shell.tv_focus, Some(2));
        assert!(!view.handle_key_input_full("k", Some("k"), false, true, false, false));
        assert!(!view.palette_open);
        assert!(!view.settings_open);

        assert_eq!(
            view.paste_into_terminal("echo blocked"),
            Err(SurfaceError::TvKioskReadOnly)
        );
    }

    #[test]
    fn tv_wallboard_surfaces_readonly_ptc_status_pill_only() {
        let mut view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x11; 16],
                approval_nonce: [0x22; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("prod".to_owned()),
                resource_path: "https://example.test".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Confirm".to_owned(),
                expires_ns: 9_000,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 5,
                script_sha256: srx_proto::ContentDigest([0xAA; 32]),
                vm_ops_used: 10,
                host_calls_used: 1,
                peak_heap_bytes: 512,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: Vec::new(),
                rolled_back_paths: Vec::new(),
                rollback_handle: None,
            },
        };
        view.shell.apply_ptc_run_rep(&rep);
        let model = build_tv_wallboard_model(&view, 1920, 1080, 0, 1);
        let safety_tile = model.tiles.iter().find(|t| t.tile_id == 3);
        assert_eq!(
            safety_tile.map(|t| t.detail_line.as_str()),
            Some("PTC PAUSED · Read-only TV")
        );
    }

    #[test]
    fn sanitize_tv_viewport_clamps_non_finite_and_oversized_1062() {
        assert_eq!(sanitize_tv_viewport_px((f32::NAN, f32::NAN)), (640, 360));
        assert_eq!(
            sanitize_tv_viewport_px((f32::INFINITY, f32::NEG_INFINITY)),
            (640, 360)
        );
        assert_eq!(sanitize_tv_viewport_px((-10.0, 0.0)), (640, 360));
        assert_eq!(sanitize_tv_viewport_px((1920.0, 1080.0)), (1920, 1080));
        assert_eq!(
            sanitize_tv_viewport_px((99_999.0, 50_000.0)),
            (16_384, 16_384)
        );
    }

    #[test]
    fn tv_wallboard_tile4_surfaces_read_only_quota_status_and_respects_toggle() {
        let mut view = SharbhDesktopView::new(None, true, ThemeId::SharbhDark, false);
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(1_750_000_000_000_000_000i64);
        let quota = srx_proto::QuotaSummaryResp {
            quota_revision: 4,
            active_provider: Some("openai".to_owned()),
            active_account_fp: Some("fp1234567890".to_owned()),
            quarantined_accounts: 0,
            draining_accounts: 0,
            windows: vec![srx_proto::QuotaWindowStatusDto {
                account_fp: "fp1234567890".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: Some(40),
                remaining_requests: Some(30),
                limit_tokens: None,
                remaining_tokens: None,
                reset_at_ns: Some(now_ns + 600_000_000_000),
                staleness_ms: 42,
                updated_ns: now_ns,
            }],
        };

        // Disconnected preserves OFFLINE and theme fallback.
        let mut live = view.shell.live_state().clone();
        live.connected = false;
        live.quota_summary = Some(quota.clone());
        view.shell.set_live_state_for_test(live.clone());
        let offline = build_tv_wallboard_model(&view, 1920, 1080, 0, 1);
        let tile4 = offline
            .tiles
            .iter()
            .find(|t| t.tile_id == 4)
            .unwrap_or_else(|| panic!("missing tile 4"));
        assert_eq!(tile4.status_badge, "OFFLINE");
        assert!(tile4.detail_line.contains("Theme sharbh-dark"));

        // Connected with toggle on surfaces active quota percentage.
        live.connected = true;
        view.settings_desk.model.show_byo_quota_telemetry = true;
        view.shell.set_live_state_for_test(live.clone());
        let healthy = build_tv_wallboard_model(&view, 1920, 1080, 0, 1);
        let tile4 = healthy
            .tiles
            .iter()
            .find(|t| t.tile_id == 4)
            .unwrap_or_else(|| panic!("missing tile 4"));
        assert_eq!(tile4.status_badge, "LIVE");
        assert_eq!(tile4.detail_line, "Quota: openai/work 75% left · safe view");

        // Exhausted pool triggers QUOTA ALERT with read-only detail.
        live.pool_status = Some(srx_proto::PoolStatusResp {
            quota_revision: 4,
            accounts: vec![srx_proto::PoolAccountStatusDto {
                account_fp: "fp1234567890".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "work".to_owned(),
                auth_kind: "oauth".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                status: "cooldown".to_owned(),
                draining: false,
                reason_code: Some("429_rate_limit".to_owned()),
                consecutive_faults: 2,
                weight: 100,
                token_epoch: 1,
                cooldown_until_ns: Some(now_ns + 600_000_000_000),
                updated_ns: now_ns,
            }],
            session_overrides: Vec::new(),
        });
        view.shell.set_live_state_for_test(live);
        let exhausted = build_tv_wallboard_model(&view, 1920, 1080, 0, 1);
        let tile4 = exhausted
            .tiles
            .iter()
            .find(|t| t.tile_id == 4)
            .unwrap_or_else(|| panic!("missing tile 4"));
        assert_eq!(tile4.status_badge, "QUOTA ALERT");
        assert!(tile4.detail_line.contains("All 1 accounts unavailable"));

        // Toggle off restores the theme safe view line.
        view.settings_desk.model.show_byo_quota_telemetry = false;
        let hidden = build_tv_wallboard_model(&view, 1920, 1080, 0, 1);
        let tile4 = hidden
            .tiles
            .iter()
            .find(|t| t.tile_id == 4)
            .unwrap_or_else(|| panic!("missing tile 4"));
        assert_eq!(tile4.status_badge, "LIVE");
        assert!(tile4.detail_line.contains("Theme sharbh-dark"));

        // Expired 0/100 window renders "reset" instead of stale "0% left".
        let mut expired_live = view.shell.live_state().clone();
        expired_live.pool_status = None;
        if let Some(q) = expired_live.quota_summary.as_mut()
            && let Some(w) = q.windows.first_mut()
        {
            w.remaining_requests = Some(0);
            w.reset_at_ns = Some(now_ns - 1_000);
        }
        view.settings_desk.model.show_byo_quota_telemetry = true;
        view.shell.set_live_state_for_test(expired_live);
        let reset_model = build_tv_wallboard_model(&view, 1920, 1080, 0, 1);
        let tile4 = reset_model
            .tiles
            .iter()
            .find(|t| t.tile_id == 4)
            .unwrap_or_else(|| panic!("missing tile 4"));
        assert_eq!(tile4.status_badge, "LIVE");
        assert_eq!(tile4.detail_line, "Quota: openai/work reset · safe view");
    }
}
