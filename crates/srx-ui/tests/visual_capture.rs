#![cfg(feature = "gpui-screenshot")]
#![forbid(unsafe_code)]

//! Offscreen Metal visual capture harness for `SharbhDesktopView` across desktop themes.
//!
//! Captures real `1360x860` RGBA frames via GPUI 0.3 `HeadlessAppContext::capture_screenshot`
//! backed by `gpui_platform::current_headless_renderer()` (no macOS Screen Recording prompt).
//! Set `SRX_SCREENSHOT_DIR` to write PNGs for visual inspection; without it, pixel invariants
//! are still verified in-memory.

use gpui::{AppContext, HeadlessAppContext, px, size};
use srx_icons::theme::ThemeId;
use srx_kit::{
    ChromePosture, TabStripOrientation, TabStripRevealTrigger, TabStripVisibility, ToolId,
    WorkspaceMode,
};
use srx_proto::{
    BackendTrustTier, ChatBackendEntry, ChatSessionRecord, EgressTier, WorktreeCardState,
    WorktreeRecord,
};
use srx_ui::daemon::DesktopLiveState;
use srx_ui::gpui_app::{ReviewSubTab, SettingsSection, SharbhDesktopView};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const CAPTURE_W: f32 = 1360.0;
const CAPTURE_H: f32 = 860.0;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_workspace(tag: &str) -> Result<PathBuf, String> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-ui-visual-capture-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/srx-ui/src/gpui"))
        .map_err(|e| format!("create workspace dirs: {e}"))?;
    std::fs::create_dir_all(dir.join("design")).map_err(|e| format!("create design dir: {e}"))?;
    std::fs::write(
        dir.join("crates/srx-ui/src/gpui/tabs.rs"),
        concat!(
            "//! Integrated top bar and swipeable session strip controller.\n",
            "\n",
            "use srx_kit::{ChromeLayoutInput, ChromeLayoutSolver, TabStripOrientation};\n",
            "\n",
            "pub const DEFAULT_TOP_BAR_HEIGHT_PX: f32 = 40.0;\n",
            "pub const MIN_DRAG_CORRIDOR_PX: f32 = 80.0;\n",
            "\n",
            "/// Solves visible tab count, pill collapse state, and drag corridor width.\n",
            "pub fn solve_tabs(viewport_w: f32, rail_w: f32, tab_count: usize) -> usize {\n",
            "    let right_chrome = 560.0;\n",
            "    let available = (viewport_w - rail_w - right_chrome).max(0.0);\n",
            "    if tab_count == 0 || available < 160.0 {\n",
            "        return 0;\n",
            "    }\n",
            "    let per_tab = 140.0;\n",
            "    let max_visible = (available / per_tab).floor() as usize;\n",
            "    max_visible.min(tab_count).max(1)\n",
            "}\n",
            "\n",
            "pub fn layout_summary(orientation: TabStripOrientation, tabs: usize) -> &'static str {\n",
            "    match (orientation, tabs) {\n",
            "        (TabStripOrientation::Vertical, _) => \"vertical-rail\",\n",
            "        (TabStripOrientation::Horizontal, 0) => \"empty\",\n",
            "        (TabStripOrientation::Horizontal, _) => \"horizontal-strip\",\n",
            "    }\n",
            "}\n",
        ),
    )
    .map_err(|e| format!("write tabs.rs: {e}"))?;
    std::fs::write(
        dir.join("crates/srx-ui/src/gpui/thread.rs"),
        concat!(
            "//! Centered reading-column thread stage with incremental Markdown.\n",
            "\n",
            "use gpui::{Styled, div, px};\n",
            "\n",
            "pub const READING_COLUMN_MAX_W_PX: f32 = 760.0;\n",
            "\n",
            "pub fn reading_column_width(viewport_w: f32) -> f32 {\n",
            "    viewport_w.min(READING_COLUMN_MAX_W_PX)\n",
            "}\n",
            "\n",
            "pub fn should_show_starter_chips(cards: usize, nodes: usize, blocks: usize) -> bool {\n",
            "    cards <= 1 && nodes == 0 && blocks == 0\n",
            "}\n",
            "\n",
            "pub fn render_placeholder() -> gpui::Div {\n",
            "    div().w_full().max_w(px(READING_COLUMN_MAX_W_PX)).mx_auto()\n",
            "}\n",
        ),
    )
    .map_err(|e| format!("write thread.rs: {e}"))?;
    std::fs::write(
        dir.join("crates/srx-ui/src/gpui/rail.rs"),
        "pub fn render_rail() {}\n",
    )
    .map_err(|e| format!("write rail.rs: {e}"))?;
    std::fs::write(dir.join("design/workbench.md"), "# Workbench\n")
        .map_err(|e| format!("write workbench.md: {e}"))?;
    std::fs::write(dir.join("Cargo.toml"), "[workspace]\n")
        .map_err(|e| format!("write Cargo.toml: {e}"))?;
    Ok(dir)
}

fn seed_sessions(view: &mut SharbhDesktopView) {
    let make = |id: &str, title: &str, mode: &str, updated_ns: i64| ChatSessionRecord {
        session_id: id.to_owned(),
        parent_session_id: None,
        repo_id: "sharbh".to_owned(),
        title: title.to_owned(),
        agent_mode: mode.to_owned(),
        autonomy_mode: "supervised".to_owned(),
        sandbox_tier: "workspace".to_owned(),
        egress_tier: "airgap_local".to_owned(),
        tainted: false,
        archived: false,
        created_ns: 1_750_000_000_000_000_000,
        updated_ns,
        worktree_id: Some("wt-workbench".to_owned()),
        terminal_session_id: None,
        browser_profile_id: None,
    };
    view.oc.sessions = vec![
        make(
            "sess-polish",
            "Polish desktop UI",
            "Build",
            1_750_000_003_000_000_000,
        ),
        make(
            "sess-tabs",
            "Tab solver audit",
            "Plan",
            1_750_000_002_000_000_000,
        ),
        make(
            "sess-stream",
            "UDS stream check",
            "Build",
            1_750_000_001_000_000_000,
        ),
    ];
    view.oc.active_session_id = Some("sess-polish".to_owned());
}

fn seed_worktrees(view: &mut SharbhDesktopView, workspace: &Path) {
    let live = DesktopLiveState {
        connected: true,
        worktrees: vec![
            WorktreeRecord {
                id: "wt-workbench".to_owned(),
                slug: "workbench-polish".to_owned(),
                branch: "main".to_owned(),
                path: workspace.display().to_string(),
                base_ref: "origin/main".to_owned(),
                card_state: WorktreeCardState::InProgress,
                created_ns: 1_750_000_000_000_000_000,
                updated_ns: 1_750_000_003_000_000_000,
            },
            WorktreeRecord {
                id: "wt-audit".to_owned(),
                slug: "proto-audit".to_owned(),
                branch: "feat/proto".to_owned(),
                path: workspace.display().to_string(),
                base_ref: "origin/main".to_owned(),
                card_state: WorktreeCardState::InReview,
                created_ns: 1_750_000_000_000_000_000,
                updated_ns: 1_750_000_001_000_000_000,
            },
        ],
        egress_tier: Some(EgressTier::AirgapLocal),
        ..Default::default()
    };
    view.apply_daemon_snapshot(live);
    view.selected_worktree = Some("wt-workbench".to_owned());
}

fn seed_backends(view: &mut SharbhDesktopView) {
    view.chat_egress_tier = EgressTier::AirgapLocal;
    view.chat_backends = vec![
        ChatBackendEntry {
            profile_id: "local-ollama".to_owned(),
            label: "Ollama · qwen2.5-coder:14b".to_owned(),
            provider_id: "ollama".to_owned(),
            trust_tier: BackendTrustTier::NativeLocal,
            available: true,
            models: vec!["qwen2.5-coder:14b".to_owned()],
            keyring_ref: None,
            detail: Some("loopback".to_owned()),
        },
        ChatBackendEntry {
            profile_id: "cloud-anthropic".to_owned(),
            label: "Anthropic · claude-sonnet".to_owned(),
            provider_id: "anthropic".to_owned(),
            trust_tier: BackendTrustTier::NativeCloudProxy,
            available: true,
            models: vec!["claude-sonnet-4".to_owned()],
            keyring_ref: Some("keychain:anthropic".to_owned()),
            detail: None,
        },
    ];
    view.selected_backend_id = Some("local-ollama".to_owned());
}

fn seed_rich_timeline(view: &mut SharbhDesktopView) {
    view.chat_timeline.push_thinking(
        "Analyzed layout rhythm across four desktop themes",
        "Measured top-bar control density, reading column width (760 px), and sidebar border layering.",
    );
    let md = concat!(
        "## Workbench Visual Hierarchy\n\n",
        "The resting ThreadFirst canvas keeps one centered 760 px reading spine so prose, code blocks, and the composer share clean vertical alignment.\n\n",
        "- Single-surface elevated composer with quiet action row\n",
        "- Monospace syntax-highlighted code blocks with edge-to-edge headers\n",
        "- Transparent inactive sidebar rows to eliminate brick stacking\n\n",
        "> Calm defaults reduce visual noise while keeping approval capsules unmistakable.\n\n",
        "```rust\n",
        "pub fn solve_tabs(viewport_w: f32, rail_w: f32, tab_count: usize) -> TabLayout {\n",
        "    let available = (viewport_w - rail_w - RIGHT_CHROME_PX).max(0.0);\n",
        "    if tab_count == 0 || available < MIN_TAB_STRIP_PX {\n",
        "        return TabLayout::collapsed(tab_count);\n",
        "    }\n",
        "    TabLayout::pinned(tab_count, available)\n",
        "}\n",
        "```\n",
    );
    view.chat_timeline.push_delta(md);
    view.chat_timeline.seal_turn();
    view.chat_timeline.push_tool_output_with_cas(
        "cargo test -p srx-ui --features gpui-headless --lib",
        "running 142 tests ... ok\ntest result: ok. 142 passed; 0 failed",
        Some("blake3:9f84c2a17e6b3d018842fa19".to_owned()),
        4096,
    );
}

fn capture_frame(
    cx: &mut HeadlessAppContext,
    name: &str,
    theme_id: ThemeId,
    workspace: PathBuf,
    configure: impl FnOnce(&mut SharbhDesktopView),
) -> Result<image::RgbaImage, String> {
    let window = cx
        .open_window(size(px(CAPTURE_W), px(CAPTURE_H)), |window, cx| {
            cx.new(|cx| {
                let handle = cx.focus_handle();
                let mut view = SharbhDesktopView::with_workspace(
                    None,
                    Some(workspace),
                    false,
                    theme_id,
                    false,
                );
                view.set_focus_handle(handle.clone());
                view.shell.layout.mode = WorkspaceMode::ThreadFirst;
                configure(&mut view);
                window.focus(&handle, cx);
                view
            })
        })
        .map_err(|e| format!("open headless Metal window: {e}"))?;

    cx.run_until_parked();
    cx.update_window(window.into(), |_, window, cx| {
        let _ = window.draw(cx);
    })
    .map_err(|e| format!("draw headless frame: {e}"))?;
    cx.run_until_parked();
    let img = cx
        .capture_screenshot(window.into())
        .map_err(|e| format!("capture Metal screenshot: {e}"))?;

    let scale_x = img.width() / CAPTURE_W as u32;
    let scale_y = img.height() / CAPTURE_H as u32;
    assert!(
        (1..=4).contains(&scale_x)
            && scale_x == scale_y
            && img.width() == CAPTURE_W as u32 * scale_x
            && img.height() == CAPTURE_H as u32 * scale_y,
        "{name} unexpected backing size: {}x{} (logical {}x{})",
        img.width(),
        img.height(),
        CAPTURE_W,
        CAPTURE_H
    );

    let first = img.get_pixel(0, 0);
    let has_variation = img.pixels().any(|p| p != first);
    assert!(has_variation, "{name} captured a flat uniform frame");

    if let Ok(dir) = std::env::var("SRX_SCREENSHOT_DIR") {
        let out_dir = PathBuf::from(dir);
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("create SRX_SCREENSHOT_DIR: {e}"))?;
        let out_path = out_dir.join(format!("{name}.png"));
        img.save(&out_path)
            .map_err(|e| format!("save PNG screenshot: {e}"))?;
        println!(
            "saved {name}.png ({}x{}) -> {}",
            img.width(),
            img.height(),
            out_path.display()
        );
    }

    let _ = cx.update_window(window.into(), |_, window, _| {
        window.remove_window();
    });
    cx.run_until_parked();
    Ok(img)
}

fn main() -> Result<(), String> {
    let text_system = gpui_platform::current_platform(true).text_system();
    let mut cx = HeadlessAppContext::with_platform(text_system, Arc::new(()), || {
        gpui_platform::current_headless_renderer()
    });
    let workspace = make_temp_workspace("themes")?;

    let _ = capture_frame(
        &mut cx,
        "sharbh-dark-empty",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "sharbh-dark-active",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "sharbh-light-active",
        ThemeId::SharbhLight,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let shunya_img = capture_frame(
        &mut cx,
        "shunya-dark-active",
        ThemeId::ShunyaDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;
    let has_true_black = shunya_img
        .pixels()
        .any(|p| p.0[0] == 0 && p.0[1] == 0 && p.0[2] == 0 && p.0[3] == 255);
    assert!(
        has_true_black,
        "shunya-dark-active must contain true #000000 OLED canvas pixels"
    );

    let _ = capture_frame(
        &mut cx,
        "hc-dark-active",
        ThemeId::HcDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "sharbh-dark-vertical-rail",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = false;
            view.tab_strip
                .set_orientation(TabStripOrientation::Vertical);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "ide-code-terminal",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.shell.layout.mode = WorkspaceMode::IdeFull;
            view.sidebar_collapsed = false;
            view.inspector_open = false;
            view.terminal_drawer_open = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            let _ = view.open_workspace_file("crates/srx-ui/src/gpui/thread.rs");
            let _ = view.open_workspace_file("crates/srx-ui/src/gpui/tabs.rs");
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "ide-code-terminal-light",
        ThemeId::SharbhLight,
        workspace.clone(),
        |view| {
            view.shell.layout.mode = WorkspaceMode::IdeFull;
            view.sidebar_collapsed = false;
            view.inspector_open = false;
            view.terminal_drawer_open = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            let _ = view.open_workspace_file("crates/srx-ui/src/gpui/thread.rs");
            let _ = view.open_workspace_file("crates/srx-ui/src/gpui/tabs.rs");
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "thread-inspector-diff",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            view.inspector_open = true;
            view.active_drawer_tool = ToolId::Review;
            view.review_sub_tab = ReviewSubTab::Diff;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "overlay-palette",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
            view.open_palette();
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "overlay-settings",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
            view.open_settings_section(SettingsSection::Appearance);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "thread-autohide-vertical",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Vertical);
            view.tab_strip.set_visibility(TabStripVisibility::AutoHide);
            let _ = view
                .tab_strip
                .toggle_reveal(TabStripRevealTrigger::TwoFingerSwipe);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "thread-autohide-horizontal",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::AutoHide);
            let _ = view
                .tab_strip
                .toggle_reveal(TabStripRevealTrigger::TwoFingerSwipe);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "thread-approval-popover",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
            let mut live = view.shell.live_state().clone();
            live.pending_approval_count = 2;
            live.open_gate_count = 1;
            view.apply_daemon_snapshot(live);
            view.approval_beacon_popover_open = true;
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "thread-split-terminal",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            view.sidebar_collapsed = true;
            view.tab_strip
                .set_orientation(TabStripOrientation::Horizontal);
            view.tab_strip.set_visibility(TabStripVisibility::Pinned);
            view.terminal_drawer_open = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let canvas_default = capture_frame(
        &mut cx,
        "minimal-canvas-default",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Canvas);
            view.sidebar_collapsed = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "minimal-quiet",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Quiet);
            view.sidebar_collapsed = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let _ = capture_frame(
        &mut cx,
        "minimal-pinned",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Pinned);
            view.sidebar_collapsed = false;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
        },
    )?;

    let zone0_pierce = capture_frame(
        &mut cx,
        "minimal-canvas-zone0-pierce",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Canvas);
            view.sidebar_collapsed = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
            let mut live = view.shell.live_state().clone();
            live.pending_approval_count = 1;
            view.apply_daemon_snapshot(live);
        },
    )?;

    let status_peek = capture_frame(
        &mut cx,
        "minimal-canvas-status-peek-zero-reflow",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Canvas);
            view.sidebar_collapsed = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            seed_rich_timeline(view);
            view.status_bar_peek_open = true;
        },
    )?;

    let scale = canvas_default.width() / CAPTURE_W as u32;
    let img_h = canvas_default.height();
    let img_w = canvas_default.width();
    let diff_count = |a: &image::RgbaImage, b: &image::RgbaImage, y0: u32, y1: u32| -> u64 {
        let mut diffs = 0u64;
        for y in y0..y1 {
            for x in 0..img_w {
                if a.get_pixel(x, y) != b.get_pixel(x, y) {
                    diffs += 1;
                }
            }
        }
        diffs
    };

    let top_diffs = diff_count(&canvas_default, &zone0_pierce, 0, (32 * scale).min(img_h));
    assert!(
        top_diffs > 0,
        "expected Zone-0 approval beacon to pierce Canvas top drag strip"
    );

    let mid_y0 = (60 * scale).min(img_h);
    let mid_y1 = img_h.saturating_sub(60 * scale).max(mid_y0);
    let mid_diffs = diff_count(&canvas_default, &status_peek, mid_y0, mid_y1);
    assert_eq!(
        mid_diffs, 0,
        "expected 0 px reflow inside reading column when status bar peeks ({mid_diffs} diffs)"
    );

    let bot_y0 = img_h.saturating_sub(24 * scale);
    let bot_diffs = diff_count(&canvas_default, &status_peek, bot_y0, img_h);
    assert!(
        bot_diffs > 0,
        "expected ephemeral status bar peek to render in bottom 24 px band"
    );

    let turn0_hint = capture_frame(
        &mut cx,
        "minimal-canvas-turn0-hint",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Canvas);
            view.sidebar_collapsed = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
        },
    )?;

    let turn0_hint_dismissed = capture_frame(
        &mut cx,
        "minimal-canvas-turn0-hint-dismissed",
        ThemeId::SharbhDark,
        workspace.clone(),
        |view| {
            let _ = view.set_chrome_posture(ChromePosture::Canvas);
            view.sidebar_collapsed = true;
            seed_worktrees(view, &workspace);
            seed_sessions(view);
            seed_backends(view);
            view.dismiss_canvas_turn0_hint();
        },
    )?;

    let mid_hint_diffs = diff_count(&turn0_hint, &turn0_hint_dismissed, mid_y0, mid_y1);
    assert_eq!(
        mid_hint_diffs, 0,
        "expected 0 px reflow inside reading column when turn-0 hint dismisses ({mid_hint_diffs} diffs)"
    );
    let bot_hint_y0 = img_h.saturating_sub(40 * scale);
    let bot_hint_diffs = diff_count(&turn0_hint, &turn0_hint_dismissed, bot_hint_y0, img_h);
    assert!(
        bot_hint_diffs > 0,
        "expected turn-0 hint chip to render and dismiss inside bottom 40 px band"
    );

    let _ = std::fs::remove_dir_all(&workspace);
    println!("visual_capture: 22/22 Metal screenshots verified.");
    Ok(())
}
