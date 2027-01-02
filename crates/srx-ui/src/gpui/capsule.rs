//! Sealed non-stealing `Cedar` Approval SafetyCapsule overlay (`brand/DESIGN.md` §5,
//! `VER-SURF-27`). Uses strictly hoisted `SAFETY_CAPSULES` colors and blocks `Esc`.

use crate::gpui::assets::icon;
use crate::gpui::tokens::{
    allows_elevation_shadow_for_intent_ref, cedar_capsule_palette, morph_card_radius_px,
    morph_control_radius_px, morph_inner_radius_px, rgba8,
};
use crate::gpui_app::SharbhDesktopView;
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, ParentElement, Rgba, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};
use srx_kit::sanitize_presenter_text;
use srx_proto::GateStatus;

const MAX_CAPSULE_APPROVALS: usize = 64;
const MAX_CAPSULE_GATES: usize = 64;

fn sanitize_with_fallback(raw: &str, fallback: &str) -> String {
    let clean = sanitize_presenter_text(raw);
    if clean.is_empty() {
        fallback.to_owned()
    } else {
        clean
    }
}

pub(crate) fn sanitize_capsule_approval_fields(
    id: &str,
    title: &str,
    scope: &str,
    status: &str,
    binding: &str,
) -> (String, String, String, String, String) {
    (
        sanitize_with_fallback(id, "approval"),
        sanitize_with_fallback(title, "Untitled approval"),
        sanitize_with_fallback(scope, "unknown"),
        sanitize_with_fallback(status, "pending"),
        sanitize_presenter_text(binding),
    )
}

pub(crate) fn sanitize_capsule_gate_fields(id: &str, question: &str) -> (String, String) {
    (
        sanitize_with_fallback(id, "gate"),
        sanitize_with_fallback(question, "Decision gate"),
    )
}

pub(crate) fn sanitize_thread_join_fields(thread_id: &str, relay_url: &str) -> (String, String) {
    (
        sanitize_with_fallback(thread_id, "(empty)"),
        sanitize_with_fallback(relay_url, "(empty)"),
    )
}

/// Normative ASD-STE100 micro-hint displayed when `Esc` is pressed on an open approval capsule.
pub use srx_kit::APPROVAL_ESC_MICRO_HINT;

/// Renders the sealed `Cedar` approval overlay (`SafetyCapsule`) with `Esc` blocked.
pub fn render_approval_capsule(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let cap = cedar_capsule_palette(&spec);
    let dm = view.effective_density_metrics();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let ctrl_r = morph_control_radius_px(intent);
    let inner_r = morph_inner_radius_px(intent);
    let hc = theme_id.is_high_contrast();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let live = view.shell.live_state();
    let kiosk = view.shell.is_kiosk_tv();

    let mut items = div()
        .id("safety-capsule-items")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .gap_2();
    if live.approvals.is_empty() && live.gates.is_empty() {
        items = items.child(
            div()
                .text_xs()
                .text_color(rgba8(cap.fg()))
                .child("No pending approvals or decision gates."),
        );
    }

    let mut pending_idx = 0usize;
    for ap in live.approvals.iter().take(MAX_CAPSULE_APPROVALS) {
        let id_ok = ap.id.clone();
        let id_session = ap.id.clone();
        let id_deny = ap.id.clone();
        let (clean_id, clean_title, clean_scope, clean_status, clean_binding) =
            sanitize_capsule_approval_fields(
                &ap.id,
                &ap.title,
                &ap.scope,
                &ap.status,
                &crate::daemon::format_approval_binding(ap),
            );
        let is_selected = if ap.status == "pending" {
            let sel = pending_idx == view.approval_selected;
            pending_idx += 1;
            sel
        } else {
            false
        };
        items = items.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(ctrl_r))
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(if is_selected {
                    rgba8(cap.fg())
                } else {
                    rgba8(cap.border())
                })
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(icon("shield", 13.0, cap.fg()))
                        .child(format!("[APPROVAL] {clean_title}")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(format!("{clean_scope} · {clean_status}")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(clean_binding),
                )
                .child({
                    let digest = ap.canonical_payload_blake3();
                    let short_hex: String =
                        digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(format!("payload blake3: {short_hex}"))
                })
                .when(!kiosk && ap.status == "pending", |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_row()
                            .gap_2()
                            .child(
                                div()
                                    .id(SharedString::from(format!("cap-ap-ok-{clean_id}")))
                                    .px_3()
                                    .py_1()
                                    .rounded(px(inner_r))
                                    .bg(rgba8(cap.fg()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.bg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval(id_ok.clone(), true);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Allow (Enter)"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("cap-ap-session-{clean_id}")))
                                    .px_3()
                                    .py_1()
                                    .rounded(px(inner_r))
                                    .bg(rgba8(cap.bg()))
                                    .border_1()
                                    .border_color(rgba8(cap.border()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.fg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval_with_note(
                                            id_session.clone(),
                                            true,
                                            Some("allow_for_session".to_owned()),
                                        );
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Allow session (S)"),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("cap-ap-deny-{clean_id}")))
                                    .px_3()
                                    .py_1()
                                    .rounded(px(inner_r))
                                    .bg(rgba8(cap.bg()))
                                    .border_1()
                                    .border_color(rgba8(cap.border()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.fg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let res = this.decide_approval(id_deny.clone(), false);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Deny (D)"),
                            ),
                    )
                }),
        );
    }

    for gate in live.gates.iter().take(MAX_CAPSULE_GATES) {
        let gid = gate.id.clone();
        let (clean_gid, clean_question) = sanitize_capsule_gate_fields(&gate.id, &gate.question);
        let is_selected = if gate.status == GateStatus::Open {
            let sel = pending_idx == view.approval_selected;
            pending_idx += 1;
            sel
        } else {
            false
        };
        items = items.child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_3()
                .rounded(px(ctrl_r))
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(if is_selected {
                    rgba8(cap.fg())
                } else {
                    rgba8(cap.border())
                })
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(format!("[GATE] {clean_question}")),
                )
                .when(!kiosk && gate.status == GateStatus::Open, |el| {
                    el.child(
                        div()
                            .id(SharedString::from(format!("cap-gate-ok-{clean_gid}")))
                            .px_3()
                            .py_1()
                            .rounded(px(inner_r))
                            .bg(rgba8(cap.fg()))
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgba8(cap.bg()))
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let res = this.resolve_gate(gid.clone(), "approve".to_owned());
                                this.apply_action_status(res);
                                cx.notify();
                            }))
                            .child("Approve Gate (Enter)"),
                    )
                }),
        );
    }

    let card_body = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(px(dm.capsule_gap_px as f32))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(icon("shield", 16.0, cap.fg()))
                        .child("Sealed Cedar Approvals"),
                )
                .child(
                    div()
                        .id("capsule-btn-minimize")
                        .debug_selector(|| "capsule-btn-minimize".to_owned())
                        .px_2()
                        .py_1()
                        .rounded(px(ctrl_r))
                        .bg(rgba8(cap.bg()))
                        .border_1()
                        .border_color(rgba8(cap.border()))
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgba8(cap.fg()))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.minimize_approval_capsule();
                            cx.notify();
                        }))
                        .child("Minimize (Alt+A)"),
                ),
        )
        .when(view.approval_esc_hint_visible, |el| {
            el.child(
                div()
                    .id("capsule-esc-hint")
                    .debug_selector(|| "capsule-esc-hint".to_owned())
                    .px_3()
                    .py_2()
                    .rounded(px(ctrl_r))
                    .bg(rgba8(cap.bg()))
                    .border_1()
                    .border_color(rgba8(cap.border()))
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgba8(cap.fg()))
                    .child(APPROVAL_ESC_MICRO_HINT),
            )
        })
        .child(items)
        .into_any_element();

    crate::gpui::widgets::render_zone0_overlay_slot(
        &cap,
        hc,
        shadows_allowed,
        crate::gpui::widgets::Zone0SlotMetrics {
            max_w_px: 560.0,
            pad_px: dm.capsule_pad_px as f32,
            gap_px: dm.capsule_gap_px as f32,
            card_radius_px: card_r,
        },
        card_body,
    )
}

/// Renders the Zone-0 confirmation overlay for a staged `srx://thread/` deep link (`>= 500 ms` dwell).
pub fn render_thread_join_capsule(
    view: &SharbhDesktopView,
    cx: &mut Context<'_, SharbhDesktopView>,
) -> impl IntoElement {
    let theme_id = view.shell.theme_ref();
    let spec = view.shell.active_palette();
    let cap = cedar_capsule_palette(&spec);
    let dm = view.effective_density_metrics();
    let intent = view.shell.active_effect_intent();
    let card_r = morph_card_radius_px(intent);
    let ctrl_r = morph_control_radius_px(intent);
    let hc = theme_id.is_high_contrast();
    let shadows_allowed = allows_elevation_shadow_for_intent_ref(theme_id, intent);
    let kiosk = view.shell.is_kiosk_tv();
    let scrim_alpha = (f32::from(cap.scrim_min_alpha()) / 255.0).max(0.55);
    let (thread_id, relay_url) = view
        .pending_thread_join
        .as_ref()
        .map(|p| (p.thread_id.as_str(), p.relay_url.as_str()))
        .unwrap_or(("", ""));
    let (clean_thread_id, clean_relay_url) = sanitize_thread_join_fields(thread_id, relay_url);

    div()
        .id("safety-thread-join-scrim")
        .debug_selector(|| "safety-thread-join-scrim".to_owned())
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: scrim_alpha,
        })
        // Swallow backdrop clicks so external thread joins never auto-confirm.
        .on_click(|_, _, _| {})
        .child(
            div()
                .id("safety-thread-join-card")
                .debug_selector(|| "safety-thread-join-card".to_owned())
                .flex()
                .flex_col()
                .w(px(520.0))
                .gap(px(dm.capsule_gap_px as f32))
                .p(px(dm.capsule_pad_px as f32))
                .rounded(px(card_r))
                .bg(rgba8(cap.bg()))
                .when(hc, |el| el.border_2())
                .when(!hc, |el| el.border_1())
                .border_color(rgba8(cap.border()))
                .when(shadows_allowed, |el| el.shadow_lg())
                .on_click(|_, _, _| {})
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgba8(cap.fg()))
                        .child(icon("shield", 16.0, cap.fg()))
                        .child("Confirm Thread Join"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(format!("Thread: {clean_thread_id}")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(format!("Relay: {clean_relay_url}")),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child("Wait 500 ms before you confirm this external thread link."),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .when(!kiosk, |el| {
                            el.child(
                                div()
                                    .id("capsule-thread-join-confirm")
                                    .debug_selector(|| "capsule-thread-join-confirm".to_owned())
                                    .px_3()
                                    .py_1()
                                    .rounded(px(ctrl_r))
                                    .bg(rgba8(cap.fg()))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgba8(cap.bg()))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let elapsed_ms =
                                            this.pending_thread_join.as_ref().map_or(0, |p| {
                                                u64::try_from(p.opened_at.elapsed().as_millis())
                                                    .unwrap_or(u64::MAX)
                                            });
                                        let res = this.confirm_pending_thread_join(elapsed_ms);
                                        this.apply_action_status(res);
                                        cx.notify();
                                    }))
                                    .child("Confirm Join"),
                            )
                        })
                        .child(
                            div()
                                .id("capsule-thread-join-minimize")
                                .debug_selector(|| "capsule-thread-join-minimize".to_owned())
                                .px_3()
                                .py_1()
                                .rounded(px(ctrl_r))
                                .bg(rgba8(cap.bg()))
                                .border_1()
                                .border_color(rgba8(cap.border()))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(cap.fg()))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_minimize_pending_thread_join();
                                    cx.notify();
                                }))
                                .child("Minimize (Alt+A)"),
                        )
                        .child(
                            div()
                                .id("capsule-thread-join-cancel")
                                .debug_selector(|| "capsule-thread-join-cancel".to_owned())
                                .px_3()
                                .py_1()
                                .rounded(px(ctrl_r))
                                .bg(rgba8(cap.bg()))
                                .border_1()
                                .border_color(rgba8(cap.border()))
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgba8(cap.fg()))
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_pending_thread_join();
                                    cx.notify();
                                }))
                                .child("Deny"),
                        ),
                )
                .child(
                    div()
                        .id("capsule-thread-join-esc-hint")
                        .debug_selector(|| "capsule-thread-join-esc-hint".to_owned())
                        .text_xs()
                        .text_color(rgba8(cap.fg()))
                        .child(APPROVAL_ESC_MICRO_HINT),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsule_sanitizes_hostile_approval_gate_and_thread_join_fields() {
        let dirty = "\x1b[31mSafe\x1b[0m\x1b]0;title\x07\u{202E}X\x1b\n";
        let (id, title, scope, status, binding) =
            sanitize_capsule_approval_fields(dirty, dirty, dirty, dirty, dirty);
        for field in [&id, &title, &scope, &status, &binding] {
            assert!(!field.contains('\x1b'));
            assert!(!field.contains('\u{202E}'));
            assert!(!field.contains('\n'));
            assert!(field.contains("Safe"));
        }

        let (empty_id, empty_title, empty_scope, empty_status, empty_binding) =
            sanitize_capsule_approval_fields("\x1b[0m", "", "\u{202E}", "\n", "");
        assert_eq!(empty_id, "approval");
        assert_eq!(empty_title, "Untitled approval");
        assert_eq!(empty_scope, "unknown");
        assert_eq!(empty_status, "pending");
        assert!(empty_binding.is_empty());

        let (gid, q) = sanitize_capsule_gate_fields(dirty, "");
        assert!(!gid.contains('\x1b'));
        assert_eq!(q, "Decision gate");
        assert_eq!(sanitize_capsule_gate_fields("", dirty).0, "gate");

        let (tid, url) = sanitize_thread_join_fields(dirty, "\x1b]0;t\x07");
        assert!(!tid.contains('\x1b'));
        assert_eq!(url, "(empty)");
        assert_eq!(sanitize_thread_join_fields("", "wss://r").0, "(empty)");
    }
}
