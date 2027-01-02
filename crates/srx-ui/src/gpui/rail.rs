//! Left worktree and collapsible file tree rail (`design/workbench.md`, `design/icons.md`).

use crate::gpui::assets::{file_icon, icon};
use crate::gpui::tokens::{
    morph_card_radius_px, morph_chip_radius_px, morph_chrome_bg_palette, rgba8,
    surface_divider_ref, surface_pane_border_ref,
};
use crate::gpui::widgets::SrxTextInput;
use crate::gpui_app::{InputTarget, SharbhDesktopView};
use crate::security::DropPasteGuard;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

const MAX_TREE_ROWS: usize = 128;
const MAX_FLAT_FILTER_ROWS: usize = 64;

fn render_rail_session_search(
    view: &SharbhDesktopView,
    chip_r: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let chrome = spec.chrome();
    let focused = view.active_input == InputTarget::OcSessionSearch;
    let display = if focused {
        view.ime_state.display_with_preedit(&view.oc.session_query)
    } else {
        view.oc.session_query.clone()
    };
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1()
        .px_2()
        .child(
            div()
                .id("rail-sess-search")
                .debug_selector(|| "rail-sess-search".to_owned())
                .flex_1()
                .min_w_0()
                .px_2()
                .py_0p5()
                .rounded(px(chip_r))
                .bg(rgba8(chrome.bg_canvas))
                .border_1()
                .border_color(rgba8(surface_pane_border_ref(focused, theme_id, chrome)))
                .text_xs()
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    let _ = this.focus_input(InputTarget::OcSessionSearch);
                    cx.notify();
                }))
                .child({
                    let guard = DropPasteGuard::new();
                    let bounds_slot = if focused {
                        view.ime_state.bounds_cell()
                    } else {
                        Rc::new(Cell::new(None))
                    };
                    SrxTextInput {
                        id: "oc-session-search",
                        guard: &guard,
                        text: &display,
                        placeholder: "Filter sessions...",
                        focused,
                        fg: rgba8(chrome.fg_primary),
                        muted: rgba8(chrome.fg_muted),
                        caret_bg: rgba8(chrome.accent_primary),
                        bounds_slot,
                    }
                    .render()
                }),
        )
        .when(!view.oc.session_query.is_empty(), |el| {
            el.child(
                div()
                    .id("rail-sess-search-clear")
                    .debug_selector(|| "rail-sess-search-clear".to_owned())
                    .flex_shrink_0()
                    .px_1()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.oc.session_query.clear();
                        cx.notify();
                    }))
                    .child("×"),
            )
        })
}

/// One visible directory or file row rendered in the explorer rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerTreeRow {
    pub path: String,
    pub name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub is_collapsed: bool,
}

#[derive(Default)]
struct DirNode {
    dirs: BTreeMap<String, DirNode>,
    files: BTreeMap<String, String>,
}

fn emit_dir_rows(
    node: &DirNode,
    prefix: &str,
    depth: usize,
    collapsed_dirs: &BTreeSet<String>,
    out: &mut Vec<ExplorerTreeRow>,
) {
    for (dir_name, child) in &node.dirs {
        if out.len() >= MAX_TREE_ROWS {
            return;
        }
        let dir_path = if prefix.is_empty() {
            dir_name.clone()
        } else {
            format!("{prefix}/{dir_name}")
        };
        let is_collapsed = collapsed_dirs.contains(&dir_path);
        out.push(ExplorerTreeRow {
            path: dir_path.clone(),
            name: dir_name.clone(),
            depth,
            is_dir: true,
            is_collapsed,
        });
        if !is_collapsed {
            emit_dir_rows(child, &dir_path, depth + 1, collapsed_dirs, out);
        }
    }
    for (file_name, full_path) in &node.files {
        if out.len() >= MAX_TREE_ROWS {
            return;
        }
        out.push(ExplorerTreeRow {
            path: full_path.clone(),
            name: file_name.clone(),
            depth,
            is_dir: false,
            is_collapsed: false,
        });
    }
}

/// Maximum directory nesting depth allocated on the explorer tree (`#1058`).
const MAX_EXPLORER_TREE_DEPTH: usize = 32;

/// Builds deterministic sorted explorer rows (directories before files, respecting collapsed dirs).
#[must_use]
pub fn build_explorer_tree_rows(
    paths: &[String],
    collapsed_dirs: &BTreeSet<String>,
    flat_filter_active: bool,
) -> Vec<ExplorerTreeRow> {
    if flat_filter_active {
        return paths
            .iter()
            .take(MAX_FLAT_FILTER_ROWS)
            .map(|rel| ExplorerTreeRow {
                path: rel.clone(),
                name: rel
                    .split(['/', '\\'])
                    .rfind(|s| !s.is_empty())
                    .unwrap_or(rel.as_str())
                    .to_owned(),
                depth: 0,
                is_dir: false,
                is_collapsed: false,
            })
            .collect();
    }

    let mut root = DirNode::default();
    for rel in paths {
        let segs: Vec<&str> = rel.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        let norm = segs.join("/");
        let dir_count = segs.len().saturating_sub(1);
        let walk_dirs = dir_count.min(MAX_EXPLORER_TREE_DEPTH);
        let mut cursor = &mut root;
        for &seg in segs.iter().take(walk_dirs) {
            cursor = cursor.dirs.entry(seg.to_owned()).or_default();
        }
        let leaf_name = if dir_count > MAX_EXPLORER_TREE_DEPTH {
            segs[MAX_EXPLORER_TREE_DEPTH..].join("/")
        } else {
            segs[dir_count].to_owned()
        };
        cursor.files.insert(leaf_name, norm);
    }

    let mut out = Vec::new();
    emit_dir_rows(&root, "", 0, collapsed_dirs, &mut out);
    out
}

/// Renders the collapsible 248 px worktree and explorer rail.
pub fn render_rail(
    view: &SharbhDesktopView,
    effective_width_px: f32,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let spec = &spec;
    let chrome = spec.chrome();
    let syn = spec.syntax();
    let border = surface_divider_ref(theme_id, chrome);
    let intent = view.shell.active_effect_intent();
    let chip_r = morph_chip_radius_px(intent);
    let row_r = chip_r.min(6.0);
    let dm = view.effective_density_metrics();
    let row_px = dm.row_px as f32;
    let row_py = dm.row_py as f32;
    let item_gap = dm.item_gap_px as f32;
    let section_gap = dm.section_gap_px as f32;
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();
    let selected_wt = view.selected_worktree.clone();
    let active_rel = view
        .workspace
        .active_doc
        .as_ref()
        .map(|d| d.rel_path.clone());

    let mut wt_list = div().flex().flex_col().gap_1();
    if live.worktrees.is_empty() {
        wt_list = wt_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No worktrees"),
        );
    } else {
        let main_sel = selected_wt.is_none();
        wt_list = wt_list.child(
            div()
                .id("rail-wt-main-repo")
                .debug_selector(|| "rail-wt-main-repo".to_owned())
                .flex()
                .flex_row()
                .items_center()
                .gap_2()
                .px(px(row_px))
                .py(px(row_py))
                .rounded(px(morph_card_radius_px(intent).min(8.0)))
                .when(main_sel, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .border_l_2()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.clear_selected_worktree();
                    cx.notify();
                }))
                .child(icon(
                    "folder",
                    13.0,
                    if main_sel {
                        chrome.accent_primary
                    } else {
                        chrome.fg_muted
                    },
                ))
                .child(
                    div()
                        .text_xs()
                        .when(main_sel, |el| el.font_weight(FontWeight::MEDIUM))
                        .text_color(rgba8(chrome.fg_primary))
                        .child("Main Repo"),
                ),
        );
        for wt in &live.worktrees {
            let wt_id = wt.id.clone();
            let wt_status_id = wt.id.clone();
            let wt_term_id = wt.id.clone();
            let next_state = SharbhDesktopView::next_worktree_card_state(wt.card_state);
            let is_sel = selected_wt.as_deref() == Some(wt.id.as_str());
            let term_count = live
                .sessions
                .iter()
                .filter(|s| s.worktree_id.as_deref() == Some(wt.id.as_str()))
                .count();
            let (card_label, card_fg) = match wt.card_state {
                srx_proto::WorktreeCardState::Todo => ("Todo", chrome.fg_muted),
                srx_proto::WorktreeCardState::InProgress => ("In Progress", chrome.accent_primary),
                srx_proto::WorktreeCardState::InReview => ("In Review", chrome.status_warn),
                srx_proto::WorktreeCardState::Completed => ("Done", chrome.status_pass),
            };
            wt_list = wt_list.child(
                div()
                    .id(SharedString::from(format!("rail-wt-{}", wt.id)))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .when(is_sel, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                            .border_l_2()
                            .border_color(rgba8(chrome.accent_primary))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_worktree(wt_id.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .child(icon(
                                "git-branch",
                                13.0,
                                if is_sel {
                                    chrome.accent_primary
                                } else {
                                    chrome.fg_muted
                                },
                            ))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_xs()
                                            .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                                            .text_color(rgba8(chrome.fg_primary))
                                            .child(wt.slug.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_muted))
                                            .child(wt.branch.clone()),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("rail-wt-state-{}", wt.id)))
                                    .px_1()
                                    .py(px(1.0))
                                    .rounded(px(chip_r))
                                    .bg(rgba8(chrome.bg_recessed))
                                    .text_xs()
                                    .text_color(rgba8(card_fg))
                                    .when(!kiosk, |el| {
                                        el.cursor_pointer()
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                let res = this.update_worktree_card_state(
                                                    wt_status_id.clone(),
                                                    next_state,
                                                );
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                    })
                                    .child(card_label),
                            )
                            .when(term_count > 0, |el| {
                                el.child(
                                    div()
                                        .px_1()
                                        .py(px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .text_xs()
                                        .text_color(rgba8(chrome.status_pass))
                                        .child(format!("{term_count} term")),
                                )
                            })
                            .when(!kiosk && is_sel, |el| {
                                el.child(
                                    div()
                                        .id(SharedString::from(format!("rail-wt-term-{}", wt.id)))
                                        .px_1()
                                        .py(px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_secondary))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res =
                                                this.spawn_worktree_terminal(wt_term_id.clone());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("Term"),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("rail-wt-rm-{}", wt.id)))
                                        .px_1()
                                        .py(px(1.0))
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(chrome.status_fail))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            let res = this.remove_selected_worktree(false);
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child("×"),
                                )
                            }),
                    ),
            );
        }
    }

    let mut filters = div().flex().flex_row().flex_wrap().gap_1().px_1();
    for (label, query) in [
        ("All", ""),
        (".rs", ".rs"),
        (".md", ".md"),
        ("TOML", ".toml"),
    ] {
        let active = view.workspace.quick_open_query == query;
        let q = query.to_owned();
        filters = filters.child(
            div()
                .id(SharedString::from(format!("rail-filter-{label}")))
                .px_2()
                .py_1()
                .rounded(px(morph_chip_radius_px(intent)))
                .bg(rgba8(if active {
                    chrome.bg_selection
                } else {
                    chrome.bg_recessed
                }))
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .when(active, |el| el.font_weight(FontWeight::MEDIUM))
                .text_color(rgba8(if active {
                    chrome.accent_primary
                } else {
                    chrome.fg_muted
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_quick_open_query(q.clone());
                    cx.notify();
                }))
                .child(label),
        );
    }

    let flat_filter_active = !view.workspace.quick_open_query.is_empty();
    let match_limit = if flat_filter_active { 64 } else { 256 };
    let matched_paths: Vec<String> = view
        .workspace
        .quick_open_results(match_limit)
        .into_iter()
        .map(|(entry, _)| entry.rel_path.clone())
        .collect();
    let total_files = view.workspace.files.len();
    let matched_count = matched_paths.len();
    let rows = build_explorer_tree_rows(&matched_paths, &view.collapsed_dirs, flat_filter_active);

    let mut file_list = div().flex().flex_col().gap_1();
    if rows.is_empty() {
        file_list = file_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("Open a folder via Cmd+K"),
        );
    } else {
        for row in rows {
            if row.is_dir {
                let dir_path = row.path.clone();
                let pad_left = crate::gpui::widgets::clamped_tree_indent_px(8.0, 12.0, row.depth);
                let chevron = if row.is_collapsed {
                    "chevron-right"
                } else {
                    "chevron-down"
                };
                file_list = file_list.child(
                    div()
                        .id(SharedString::from(format!("rail-dir-{}", row.path)))
                        .flex()
                        .flex_row()
                        .items_center()
                        .min_w_0()
                        .gap_1()
                        .pl(px(pad_left))
                        .pr(px(row_px))
                        .py(px(row_py))
                        .rounded(px(row_r))
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.toggle_dir_collapsed(&dir_path);
                            cx.notify();
                        }))
                        .child(icon(chevron, 12.0, chrome.fg_muted))
                        .child(file_icon(
                            &row.path,
                            true,
                            !row.is_collapsed,
                            13.0,
                            syn,
                            chrome,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgba8(chrome.fg_secondary))
                                .child(row.name),
                        ),
                );
            } else {
                let rel = row.path.clone();
                let is_active = active_rel.as_deref() == Some(row.path.as_str());
                let pad_left = crate::gpui::widgets::clamped_tree_indent_px(20.0, 12.0, row.depth);
                file_list = file_list.child(
                    div()
                        .id(SharedString::from(format!("rail-file-{}", row.path)))
                        .flex()
                        .flex_row()
                        .items_center()
                        .min_w_0()
                        .gap_2()
                        .pl(px(pad_left))
                        .pr(px(row_px))
                        .py(px(row_py))
                        .rounded(px(row_r))
                        .when(is_active, |el| {
                            el.bg(rgba8(chrome.bg_selection))
                                .border_l_2()
                                .border_color(rgba8(chrome.accent_primary))
                        })
                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let res = this.open_workspace_file(&rel);
                            this.apply_action_status(res);
                            cx.notify();
                        }))
                        .child(file_icon(&row.path, false, false, 13.0, syn, chrome))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_xs()
                                .when(is_active, |el| el.font_weight(FontWeight::MEDIUM))
                                .text_color(rgba8(if is_active {
                                    chrome.fg_primary
                                } else {
                                    chrome.fg_secondary
                                }))
                                .child(row.name),
                        ),
                );
            }
        }
        if !flat_filter_active
            && let Some(notice) =
                crate::gpui::widgets::tree_truncation_label(matched_count, total_files)
        {
            file_list = file_list.child(
                div()
                    .px_2()
                    .py_1()
                    .text_xs()
                    .text_color(rgba8(chrome.fg_muted))
                    .child(notice),
            );
        }
    }

    let mut sess_list = div().flex().flex_col().gap_1();
    let mut visible_sessions = view.oc.filtered_sessions();
    if let Some(wt_id) = selected_wt.as_deref() {
        visible_sessions.sort_by_key(|s| usize::from(s.worktree_id.as_deref() != Some(wt_id)));
    }
    let total_sessions = visible_sessions.len();
    if visible_sessions.is_empty() {
        sess_list = sess_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No sessions"),
        );
    } else {
        for (idx, sess) in visible_sessions.into_iter().take(32).enumerate() {
            let sid = sess.session_id.clone();
            let pin_sid = sid.clone();
            let up_sid = sid.clone();
            let down_sid = sid.clone();
            let restore_sid = sid.clone();
            let is_sel = view.oc.active_session_id.as_deref() == Some(sid.as_str());
            let is_archived = sess.archived || view.oc.archived_session_ids.contains(&sid);
            let pin_pos = view.oc.pinned_ids.iter().position(|p| p == &sid);
            let pin_count = view.oc.pinned_ids.len();
            let is_pinned = pin_pos.is_some();
            let title = if sess.title.is_empty() {
                sid.clone()
            } else {
                sess.title.clone()
            };
            let mut subtitle = if is_archived {
                format!("{} · Archived", sess.agent_mode)
            } else {
                sess.agent_mode.clone()
            };
            if sess.worktree_id.is_some() {
                subtitle.push_str(" · wt");
            }
            sess_list = sess_list.child(
                div()
                    .id(SharedString::from(format!("rail-sess-{idx}")))
                    .debug_selector(move || format!("rail-sess-{idx}"))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(item_gap))
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .when(is_sel, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                            .border_l_2()
                            .border_color(rgba8(chrome.accent_primary))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.oc_switch_session(sid.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .text_xs()
                                    .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                                    .text_color(rgba8(chrome.fg_primary))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgba8(chrome.fg_muted))
                                    .child(subtitle),
                            ),
                    )
                    .when(!kiosk, |el| {
                        let mut actions = div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .flex_shrink_0()
                            .gap_1();
                        if is_archived {
                            actions = actions.child(
                                div()
                                    .id(SharedString::from(format!("rail-sess-restore-{idx}")))
                                    .debug_selector(move || format!("rail-sess-restore-{idx}"))
                                    .flex_shrink_0()
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(chrome.accent_primary))
                                    .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.oc_unarchive_session(restore_sid.clone());
                                        cx.notify();
                                    }))
                                    .child("Restore"),
                            );
                        } else {
                            if pin_pos.is_some_and(|p| p > 0) && pin_count > 1 {
                                actions = actions.child(
                                    div()
                                        .id(SharedString::from(format!("rail-sess-pin-up-{idx}")))
                                        .debug_selector(move || format!("rail-sess-pin-up-{idx}"))
                                        .flex_shrink_0()
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.oc_move_pin_up(up_sid.clone());
                                            cx.notify();
                                        }))
                                        .child("↑"),
                                );
                            }
                            if pin_pos.is_some_and(|p| p + 1 < pin_count) && pin_count > 1 {
                                actions = actions.child(
                                    div()
                                        .id(SharedString::from(format!("rail-sess-pin-down-{idx}")))
                                        .debug_selector(move || format!("rail-sess-pin-down-{idx}"))
                                        .flex_shrink_0()
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(chrome.fg_muted))
                                        .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.oc_move_pin_down(down_sid.clone());
                                            cx.notify();
                                        }))
                                        .child("↓"),
                                );
                            }
                            actions = actions.child(
                                div()
                                    .id(SharedString::from(format!("rail-sess-pin-{idx}")))
                                    .debug_selector(move || format!("rail-sess-pin-{idx}"))
                                    .flex_shrink_0()
                                    .px_1()
                                    .py_0p5()
                                    .rounded(px(chip_r))
                                    .text_xs()
                                    .text_color(rgba8(if is_pinned {
                                        chrome.accent_primary
                                    } else {
                                        chrome.fg_muted
                                    }))
                                    .hover(|s| s.bg(rgba8(chrome.bg_selection)))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.oc_toggle_pin(pin_sid.clone());
                                        cx.notify();
                                    }))
                                    .child(if is_pinned { "Pinned" } else { "Pin" }),
                            );
                        }
                        el.child(actions)
                    }),
            );
        }
    }

    let thread_filter = if view.oc.thread_provider_filter.is_empty() {
        "all"
    } else {
        view.oc.thread_provider_filter.as_str()
    };
    let visible_threads: Vec<&srx_proto::ThreadRecord> = view
        .oc
        .threads
        .iter()
        .filter(|t| view.oc.show_archived || t.status != srx_proto::ThreadStatus::Archived)
        .filter(|t| thread_filter == "all" || t.provider.eq_ignore_ascii_case(thread_filter))
        .collect();
    let total_threads = visible_threads.len();
    let mut thread_list = div().flex().flex_col().gap_1();
    if visible_threads.is_empty() {
        thread_list = thread_list.child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgba8(chrome.fg_muted))
                .child("No threads"),
        );
    } else {
        for (idx, thread) in visible_threads.into_iter().take(16).enumerate() {
            let tid = thread.id.clone();
            let is_sel = view.oc.active_thread_id.as_deref() == Some(tid.as_str());
            let title = if thread.title.is_empty() {
                tid.clone()
            } else {
                thread.title.clone()
            };
            let meta = format!(
                "{}/{} · t{} · q{}",
                thread.provider, thread.model, thread.turn_count, thread.queued_count
            );
            thread_list = thread_list.child(
                div()
                    .id(SharedString::from(format!("rail-thread-{idx}")))
                    .debug_selector(move || format!("rail-thread-{idx}"))
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .px(px(row_px))
                    .py(px(row_py))
                    .rounded(px(morph_card_radius_px(intent).min(8.0)))
                    .when(is_sel, |el| {
                        el.bg(rgba8(chrome.bg_selection))
                            .border_l_2()
                            .border_color(rgba8(chrome.accent_primary))
                    })
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_t3_thread(tid.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_xs()
                            .when(is_sel, |el| el.font_weight(FontWeight::MEDIUM))
                            .text_color(rgba8(chrome.fg_primary))
                            .child(title),
                    )
                    .child(
                        div()
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_xs()
                            .text_color(rgba8(chrome.fg_muted))
                            .child(meta),
                    ),
            );
        }
    }
    let show_thread_actions = !kiosk && !view.oc.threads.is_empty();
    let thread_quick_strip = show_thread_actions.then(|| {
        let mut strip = div()
            .id("rail-thread-actions")
            .debug_selector(|| "rail-thread-actions".to_owned())
            .flex()
            .flex_row()
            .flex_wrap()
            .gap_1()
            .px_1();
        for (id, label, kind) in [
            ("rail-thread-swap", "Swap", 0u8),
            ("rail-thread-ckpt", "Ckpt", 1u8),
            ("rail-thread-handoff", "Handoff", 2u8),
            ("rail-thread-archive", "Archive", 3u8),
            ("rail-thread-pr", "PR", 4u8),
        ] {
            strip = strip.child(
                div()
                    .id(id)
                    .debug_selector(move || id.to_owned())
                    .px_1()
                    .py_0p5()
                    .rounded(px(chip_r))
                    .bg(rgba8(chrome.bg_recessed))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let res = match kind {
                            0 => this.cycle_active_thread_provider().map(|_| ()),
                            1 => this
                                .checkpoint_active_thread("manual checkpoint".to_owned())
                                .map(|_| ()),
                            2 => {
                                let next = this.next_t3_provider().to_owned();
                                this.handoff_active_thread(next).map(|_| ())
                            }
                            3 => this.archive_active_thread().map(|_| ()),
                            _ => this.draft_selected_worktree_pr().map(|_| ()),
                        };
                        this.apply_action_status(res);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        strip
    });

    let mut logseq_nav = div()
        .flex()
        .flex_col()
        .gap_1()
        .when(view.outliner.active, |el| {
            el.pb_2().when(theme_id.is_high_contrast(), |el| {
                el.border_b_1().border_color(rgba8(border))
            })
        })
        .when(!view.outliner.active, |el| {
            el.pt_2().when(theme_id.is_high_contrast(), |el| {
                el.border_t_1().border_color(rgba8(border))
            })
        })
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .px_2()
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(if view.outliner.active {
                            chrome.accent_primary
                        } else {
                            chrome.fg_muted
                        }))
                        .child("LOGSEQ"),
                ),
        );
    for (id, label, tab_kind) in [
        ("rail-logseq-journals", "Journals", 0u8),
        ("rail-logseq-srs", "Flashcards", 1u8),
        ("rail-logseq-graph", "Graph", 2u8),
        ("rail-logseq-board", "Whiteboard", 3u8),
    ] {
        let active_row = view.outliner.active
            && matches!(
                (tab_kind, view.outliner.active_tab),
                (0, crate::gpui::outliner::DesktopOutlinerTab::Notes)
                    | (1, crate::gpui::outliner::DesktopOutlinerTab::Srs)
                    | (2, crate::gpui::outliner::DesktopOutlinerTab::Graph)
                    | (3, crate::gpui::outliner::DesktopOutlinerTab::Whiteboard)
            );
        logseq_nav = logseq_nav.child(
            div()
                .id(id)
                .debug_selector(move || id.to_owned())
                .px(px(row_px))
                .py(px(row_py))
                .rounded(px(row_r))
                .when(active_row, |el| {
                    el.bg(rgba8(chrome.bg_selection))
                        .border_l_2()
                        .border_color(rgba8(chrome.accent_primary))
                })
                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                .text_xs()
                .text_color(rgba8(if active_row {
                    chrome.fg_primary
                } else {
                    chrome.fg_secondary
                }))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.outliner.active || tab_kind == 0 {
                        this.open_journal_view();
                    }
                    match tab_kind {
                        1 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Srs);
                            this.request_outliner_srs_due();
                        }
                        2 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Graph);
                            this.request_outliner_graph_layout();
                        }
                        3 => {
                            this.outliner
                                .select_tab(crate::gpui::outliner::DesktopOutlinerTab::Whiteboard);
                        }
                        _ => {}
                    }
                    cx.notify();
                }))
                .child(label),
        );
    }
    if !view.outliner.favorites.is_empty() {
        logseq_nav = logseq_nav.child(
            div()
                .px_2()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child("FAVORITES"),
        );
        for (idx, fav) in view.outliner.favorites.iter().take(8).enumerate() {
            let fav_slug = fav.clone();
            logseq_nav = logseq_nav.child(
                div()
                    .id(SharedString::from(format!("rail-logseq-fav-{idx}")))
                    .px(px(row_px))
                    .py_0p5()
                    .rounded(px(row_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_slug(&fav_slug, None);
                        cx.notify();
                    }))
                    .child(format!("★ {fav}")),
            );
        }
    }
    if !view.outliner.recent_pages.is_empty() {
        logseq_nav = logseq_nav.child(
            div()
                .px_2()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child("RECENT"),
        );
        for (idx, rel_path) in view.outliner.recent_pages.iter().take(6).enumerate() {
            let rel = rel_path.clone();
            let label = rel_path
                .rsplit('/')
                .next()
                .unwrap_or(rel_path.as_str())
                .strip_suffix(".md")
                .or_else(|| {
                    rel_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(rel_path.as_str())
                        .strip_suffix(".org")
                })
                .unwrap_or(rel_path.as_str())
                .to_owned();
            logseq_nav = logseq_nav.child(
                div()
                    .id(SharedString::from(format!("rail-logseq-recent-{idx}")))
                    .px(px(row_px))
                    .py_0p5()
                    .rounded(px(row_r))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(chrome.fg_secondary))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_page_by_rel_path(rel.clone(), None);
                        cx.notify();
                    }))
                    .child(label),
            );
        }
    }
    if view.outliner.active && !view.outliner.page_list.is_empty() {
        logseq_nav = logseq_nav.child(
            div()
                .px_2()
                .pt_1()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgba8(chrome.fg_muted))
                .child("PAGES"),
        );
        for (idx, p) in view.outliner.page_list.iter().take(12).enumerate() {
            let rel = p.rel_path.clone();
            let is_cur = p.rel_path == view.outliner.active_rel_path;
            logseq_nav = logseq_nav.child(
                div()
                    .id(SharedString::from(format!("rail-logseq-page-{idx}")))
                    .px(px(row_px))
                    .py_0p5()
                    .rounded(px(row_r))
                    .when(is_cur, |el| el.bg(rgba8(chrome.bg_selection)))
                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                    .text_xs()
                    .text_color(rgba8(if is_cur {
                        chrome.fg_primary
                    } else {
                        chrome.fg_secondary
                    }))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_outliner_page_by_rel_path(rel.clone(), None);
                        cx.notify();
                    }))
                    .child(p.title.clone()),
            );
        }
    }

    let (top_logseq, bottom_logseq) = if view.outliner.active {
        (Some(logseq_nav), None)
    } else {
        (None, Some(logseq_nav))
    };

    let scroll_body = div()
        .id("rail-scroll-area")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(px(section_gap))
        .p(px(item_gap))
        .overflow_y_scroll()
        .track_scroll(&view.rail_scroll)
        .when_some(top_logseq, |el, nav| el.child(nav))
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(if total_threads > 0 {
                                    format!("THREADS ({total_threads})")
                                } else {
                                    "THREADS".to_owned()
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-thread-filter")
                                        .debug_selector(|| "rail-thread-filter".to_owned())
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .bg(rgba8(chrome.bg_recessed))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .text_xs()
                                        .text_color(rgba8(if thread_filter == "all" {
                                            chrome.fg_muted
                                        } else {
                                            chrome.accent_primary
                                        }))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let _ = this.cycle_thread_provider_filter();
                                            cx.notify();
                                        }))
                                        .child(thread_filter.to_owned()),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("rail-new-thread")
                                            .debug_selector(|| "rail-new-thread".to_owned())
                                            .p_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let provider = this
                                                    .settings_desk
                                                    .model
                                                    .default_thread_provider
                                                    .clone();
                                                let title =
                                                    format!("Thread {}", this.oc.threads.len() + 1);
                                                let res = this
                                                    .create_t3_thread(
                                                        title,
                                                        provider,
                                                        "default".to_owned(),
                                                    )
                                                    .map(|_| ());
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                                    )
                                }),
                        ),
                )
                .when_some(thread_quick_strip, |el, strip| el.child(strip))
                .child(thread_list),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pt_2()
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_t_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child(if total_sessions > 0 {
                                    format!("SESSIONS ({total_sessions})")
                                } else {
                                    "SESSIONS".to_owned()
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-toggle-archived")
                                        .debug_selector(|| "rail-toggle-archived".to_owned())
                                        .px_1()
                                        .py_0p5()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(if view.oc.show_archived {
                                            chrome.accent_primary
                                        } else {
                                            chrome.fg_muted
                                        }))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.oc_toggle_show_archived();
                                            cx.notify();
                                        }))
                                        .child("Archived"),
                                )
                                .when(!kiosk, |el| {
                                    el.child(
                                        div()
                                            .id("rail-new-session")
                                            .debug_selector(|| "rail-new-session".to_owned())
                                            .p_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.oc_create_session();
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                                    )
                                }),
                        ),
                )
                .when(
                    !kiosk && (!view.oc.sessions.is_empty() || !view.oc.session_query.is_empty()),
                    |el| el.child(render_rail_session_search(view, chip_r, cx)),
                )
                .child(sess_list),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pt_2()
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_t_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child("WORKTREES"),
                        )
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .id("rail-new-wt-cow")
                                            .debug_selector(|| "rail-new-wt-cow".to_owned())
                                            .px_1()
                                            .py(px(1.0))
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .text_xs()
                                            .text_color(rgba8(chrome.fg_secondary))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.create_quick_worktree_cow();
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child("CoW"),
                                    )
                                    .child(
                                        div()
                                            .id("rail-new-wt")
                                            .p_1()
                                            .rounded(px(chip_r))
                                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                            .cursor_pointer()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let res = this.create_quick_worktree();
                                                this.apply_action_status(res);
                                                cx.notify();
                                            }))
                                            .child(icon("plus", 12.0, chrome.fg_secondary)),
                                    ),
                            )
                        }),
                )
                .child(wt_list),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .pt_2()
                .when(theme_id.is_high_contrast(), |el| {
                    el.border_t_1().border_color(rgba8(border))
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .px_2()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(chrome.fg_muted))
                                .child({
                                    let root_cnt =
                                        view.shell.subsystems().workspace_trust.roots.len();
                                    if root_cnt > 1 {
                                        format!("EXPLORER ({root_cnt})")
                                    } else {
                                        "EXPLORER".to_owned()
                                    }
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_1()
                                .child(
                                    div()
                                        .id("rail-trust-badge")
                                        .px_1()
                                        .rounded(px(chip_r))
                                        .text_xs()
                                        .text_color(rgba8(
                                            if view.shell.subsystems().workspace_trust.trusted {
                                                chrome.status_pass
                                            } else {
                                                chrome.status_warn
                                            },
                                        ))
                                        .when(!kiosk, |el| {
                                            el.cursor_pointer().on_click(cx.listener(
                                                |this, _, _, cx| {
                                                    let res = this.execute_palette_action(
                                                        "workspace: toggle trust",
                                                    );
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                },
                                            ))
                                        })
                                        .child(
                                            if view.shell.subsystems().workspace_trust.trusted {
                                                "Trusted"
                                            } else {
                                                "Restricted"
                                            },
                                        ),
                                )
                                .child(
                                    div()
                                        .id("rail-rescan")
                                        .p_1()
                                        .rounded(px(chip_r))
                                        .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let res = this.rescan_workspace().map(|_| ());
                                            this.apply_action_status(res);
                                            cx.notify();
                                        }))
                                        .child(icon("refresh", 12.0, chrome.fg_muted)),
                                ),
                        ),
                )
                .child(filters)
                .child(file_list),
        )
        .when(
            view.active_input == InputTarget::WorkspaceSearch
                || !view.workspace.workspace_search_query.is_empty()
                || !view.workspace.workspace_search_matches.is_empty(),
            |el| {
                let match_count = view.workspace.workspace_search_matches.len();
                let cs = view.workspace.workspace_search_case_sensitive;
                let query_summary = if view.editor_replace_buf.is_empty() {
                    format!("Query: {}", view.workspace.workspace_search_query)
                } else {
                    format!(
                        "Query: {} -> {}",
                        view.workspace.workspace_search_query, view.editor_replace_buf
                    )
                };
                let mut hits = div().flex().flex_col().gap_0p5();
                for (idx, hit) in view
                    .workspace
                    .workspace_search_matches
                    .iter()
                    .take(16)
                    .enumerate()
                {
                    let label = format!("{}:{} {}", hit.rel_path, hit.line, hit.preview.trim());
                    hits = hits.child(
                        div()
                            .id(SharedString::from(format!("rail-search-hit-{idx}")))
                            .debug_selector(move || format!("rail-search-hit-{idx}"))
                            .px_2()
                            .py_0p5()
                            .rounded(px(row_r))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .text_xs()
                            .text_color(rgba8(chrome.fg_secondary))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.open_workspace_search_hit(idx);
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child(label),
                    );
                }
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .pt_2()
                        .when(theme_id.is_high_contrast(), |el| {
                            el.border_t_1().border_color(rgba8(border))
                        })
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .px_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgba8(chrome.fg_muted))
                                        .child(format!("PROJECT SEARCH ({match_count})")),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            div()
                                                .id("rail-search-case")
                                                .debug_selector(|| "rail-search-case".to_owned())
                                                .px_1()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_xs()
                                                .text_color(rgba8(if cs {
                                                    chrome.accent_primary
                                                } else {
                                                    chrome.fg_muted
                                                }))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let _ = this.toggle_workspace_search_case();
                                                    cx.notify();
                                                }))
                                                .child("Aa"),
                                        )
                                        .child(
                                            div()
                                                .id("rail-search-run")
                                                .debug_selector(|| "rail-search-run".to_owned())
                                                .px_1()
                                                .py_0p5()
                                                .rounded(px(chip_r))
                                                .bg(rgba8(chrome.bg_recessed))
                                                .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                .text_xs()
                                                .text_color(rgba8(chrome.accent_primary))
                                                .cursor_pointer()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let res =
                                                        this.run_workspace_search().map(|_| ());
                                                    this.apply_action_status(res);
                                                    cx.notify();
                                                }))
                                                .child("Run"),
                                        )
                                        .when(!kiosk && match_count > 0, |actions| {
                                            actions.child(
                                                div()
                                                    .id("rail-search-replace-all")
                                                    .debug_selector(|| {
                                                        "rail-search-replace-all".to_owned()
                                                    })
                                                    .px_1()
                                                    .py_0p5()
                                                    .rounded(px(chip_r))
                                                    .bg(rgba8(chrome.bg_recessed))
                                                    .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                                                    .text_xs()
                                                    .text_color(rgba8(chrome.accent_primary))
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let res = this
                                                            .replace_all_in_project_workspace()
                                                            .map(|_| ());
                                                        this.apply_action_status(res);
                                                        cx.notify();
                                                    }))
                                                    .child("Replace All"),
                                            )
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .px_2()
                                .text_xs()
                                .text_color(rgba8(chrome.fg_muted))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(query_summary),
                        )
                        .child(hits),
                )
            },
        )
        .when_some(bottom_logseq, |el, nav| el.child(nav));

    let health_col = if live.connected {
        chrome.status_pass
    } else {
        chrome.status_warn
    };
    let footer = div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .px_3()
        .py_2()
        .when(theme_id.is_high_contrast(), |el| {
            el.border_t_1().border_color(rgba8(border))
        })
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .id("rail-open-settings")
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .text_color(rgba8(chrome.fg_secondary))
                        .hover(|s| s.text_color(rgba8(chrome.fg_primary)))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_settings();
                            cx.notify();
                        }))
                        .child(icon("settings", 13.0, chrome.fg_muted))
                        .child("Settings"),
                )
                .when(!kiosk, |el| {
                    el.child(
                        div()
                            .id("rail-open-pair")
                            .debug_selector(|| "rail-open-pair".to_owned())
                            .px_1()
                            .py_0p5()
                            .rounded(px(chip_r))
                            .text_xs()
                            .text_color(rgba8(chrome.accent_primary))
                            .hover(|s| s.bg(rgba8(chrome.bg_hover)))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.oc_create_pair_qr();
                                cx.notify();
                            }))
                            .child("Pair"),
                    )
                }),
        )
        .child(
            div()
                .w(px(8.0))
                .h(px(8.0))
                .rounded_full()
                .bg(rgba8(health_col)),
        );

    div()
        .flex()
        .flex_col()
        .w(px(effective_width_px))
        .h_full()
        .flex_shrink_0()
        .min_h_0()
        .bg(morph_chrome_bg_palette(spec, intent))
        .child(scroll_body)
        .child(footer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_tree_sorts_dirs_before_files_and_collapses_descendants() {
        let paths = vec![
            "Cargo.toml".to_owned(),
            "src/lib.rs".to_owned(),
            "src/sub/mod.rs".to_owned(),
            "README.md".to_owned(),
        ];
        let mut collapsed = BTreeSet::new();

        let expanded = build_explorer_tree_rows(&paths, &collapsed, false);
        let keys: Vec<(&str, usize, bool)> = expanded
            .iter()
            .map(|r| (r.path.as_str(), r.depth, r.is_dir))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("src", 0, true),
                ("src/sub", 1, true),
                ("src/sub/mod.rs", 2, false),
                ("src/lib.rs", 1, false),
                ("Cargo.toml", 0, false),
                ("README.md", 0, false),
            ]
        );

        collapsed.insert("src".to_owned());
        let after_collapse = build_explorer_tree_rows(&paths, &collapsed, false);
        assert!(
            after_collapse
                .iter()
                .any(|r| r.path == "src" && r.is_collapsed)
        );
        assert!(!after_collapse.iter().any(|r| r.path == "src/lib.rs"));
        assert!(!after_collapse.iter().any(|r| r.path == "src/sub"));

        collapsed.remove("src");
        let reopened = build_explorer_tree_rows(&paths, &collapsed, false);
        assert_eq!(reopened.len(), expanded.len());

        let flat = build_explorer_tree_rows(&paths, &collapsed, true);
        assert_eq!(flat.len(), 4);
        assert!(flat.iter().all(|r| r.depth == 0 && !r.is_dir));
    }

    #[test]
    fn explorer_tree_normalizes_slashes_and_bounds_depth_1058() {
        let deep = format!(
            "{}/leaf.rs",
            (0..256)
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let paths = vec![
            "src//nested///lib.rs".to_owned(),
            r"win\sub\main.rs".to_owned(),
            deep,
        ];
        let rows = build_explorer_tree_rows(&paths, &BTreeSet::new(), false);
        assert!(rows.iter().all(|r| !r.name.is_empty()));
        assert!(rows.iter().any(|r| r.path == "src/nested/lib.rs"));
        assert!(rows.iter().any(|r| r.path == "win/sub/main.rs"));
        assert!(rows.iter().all(|r| r.depth <= MAX_EXPLORER_TREE_DEPTH));

        let flat = build_explorer_tree_rows(&paths[..2], &BTreeSet::new(), true);
        assert_eq!(flat[0].name, "lib.rs");
        assert_eq!(flat[1].name, "main.rs");
    }
}
