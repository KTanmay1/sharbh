//! Off-thread `"chat"` and `"approval"` push-stream coordinator (`design/workbench.md`).
//!
//! Coalesces streaming deltas within `16..=33 ms` (`<= 60 Hz`) via [`WorkerWakeupFn`], tracks the
//! `256`-event replay ring (`SnapshotReset`), gates `Dormant0Hz` strictly on dirty-frame arrival,
//! and caps elapsed-time ticks at `<= 1 Hz` when unoccluded.

use crate::daemon::{WorkerWakeupFn, set_strict_main_thread_ipc_guard};
use crate::gpui_app::SharbhDesktopView;
use srx_proto::{CHAT_EVENT_REPLAY_RING_CAP, ChatStreamEvent, ChatStreamEventKind};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Minimum delta coalescing window (`16 ms`, ~60 Hz).
pub const CHAT_COALESCE_MIN_MS: u64 = 16;
/// Default delta coalescing window (`24 ms`, ~41 Hz).
pub const CHAT_COALESCE_DEFAULT_MS: u64 = 24;
/// Maximum delta coalescing window (`33 ms`, ~30 Hz).
pub const CHAT_COALESCE_MAX_MS: u64 = 33;
/// Minimum interval between unoccluded elapsed-time display updates (`1000 ms`, `<= 1 Hz`).
pub const ELAPSED_TIMER_MIN_INTERVAL_MS: u64 = 1_000;

/// Enables strict main-thread IPC assertions in debug and test builds.
pub fn enable_strict_main_thread_ipc_guard() {
    set_strict_main_thread_ipc_guard(cfg!(debug_assertions) || cfg!(test));
}

/// Summary of one drained coalesced batch ready for UI-thread application.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoalescedChatBatch {
    pub events: Vec<ChatStreamEvent>,
    pub saw_snapshot_reset: bool,
    pub saw_approval_or_error: bool,
}

#[derive(Debug, Default)]
struct StreamInner {
    pending: VecDeque<ChatStreamEvent>,
    last_seq: u64,
    last_wakeup_ms: Option<u64>,
    last_elapsed_tick_ms: Option<u64>,
    dormant: bool,
    occluded: bool,
}

/// Thread-safe coalescing buffer bridging background `"chat"` / `"approval"` push threads to GPUI.
#[derive(Clone)]
pub struct ChatStreamCoordinator {
    inner: Arc<Mutex<StreamInner>>,
    coalesce_ms: u64,
    wakeup: Option<WorkerWakeupFn>,
}

impl ChatStreamCoordinator {
    /// Creates a coordinator with clamped coalescing window (`16..=33 ms`).
    #[must_use]
    pub fn new(coalesce_ms: u64, wakeup: Option<WorkerWakeupFn>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(StreamInner::default())),
            coalesce_ms: coalesce_ms.clamp(CHAT_COALESCE_MIN_MS, CHAT_COALESCE_MAX_MS),
            wakeup,
        }
    }

    /// Updates `Dormant0Hz` and occlusion flags.
    pub fn set_visibility(&self, dormant: bool, occluded: bool) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.dormant = dormant;
        g.occluded = occluded;
    }

    /// Returns the configured coalescing interval in milliseconds.
    #[must_use]
    pub const fn coalesce_ms(&self) -> u64 {
        self.coalesce_ms
    }

    /// Enqueues a pushed stream event at `now_ms`, waking the UI thread when permitted.
    ///
    /// Returns `true` when a wakeup signal was emitted.
    pub fn push_event(&self, event: ChatStreamEvent, now_ms: u64) -> bool {
        let should_wake = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let urgent = matches!(
                event.kind,
                ChatStreamEventKind::TurnFailed { .. }
                    | ChatStreamEventKind::TurnCompleted { .. }
                    | ChatStreamEventKind::TurnCancelled
                    | ChatStreamEventKind::ApprovalRequired { .. }
                    | ChatStreamEventKind::SnapshotReset { .. }
            );
            if matches!(event.kind, ChatStreamEventKind::SnapshotReset { .. }) {
                g.pending.clear();
            } else if g.pending.len() >= CHAT_EVENT_REPLAY_RING_CAP {
                let _ = g.pending.pop_front();
            }
            g.last_seq = g.last_seq.max(event.seq);
            g.pending.push_back(event);

            if g.dormant && !urgent {
                // Dormant0Hz: never schedule idle wakeups for routine streaming deltas.
                false
            } else {
                let window_elapsed = g
                    .last_wakeup_ms
                    .is_none_or(|prev| now_ms.saturating_sub(prev) >= self.coalesce_ms);
                if urgent || window_elapsed {
                    g.last_wakeup_ms = Some(now_ms);
                    true
                } else {
                    false
                }
            }
        };

        if should_wake && let Some(wake) = &self.wakeup {
            wake();
        }
        should_wake
    }

    /// Drains all queued events into one UI-thread batch.
    #[must_use]
    pub fn drain_batch(&self) -> CoalescedChatBatch {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut batch = CoalescedChatBatch::default();
        while let Some(ev) = g.pending.pop_front() {
            if matches!(ev.kind, ChatStreamEventKind::SnapshotReset { .. }) {
                batch.saw_snapshot_reset = true;
            }
            if matches!(
                ev.kind,
                ChatStreamEventKind::TurnFailed { .. }
                    | ChatStreamEventKind::ApprovalRequired { .. }
            ) {
                batch.saw_approval_or_error = true;
            }
            batch.events.push(ev);
        }
        batch
    }

    /// Returns `true` when an elapsed-time UI tick is permitted (`<= 1 Hz`, unoccluded, non-dormant).
    #[must_use]
    pub fn allow_elapsed_timer_tick(&self, now_ms: u64) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.dormant || g.occluded {
            return false;
        }
        let due = g
            .last_elapsed_tick_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= ELAPSED_TIMER_MIN_INTERVAL_MS);
        if due {
            g.last_elapsed_tick_ms = Some(now_ms);
        }
        due
    }

    /// Returns the highest sequence number observed so far for replay-cursor resync.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.last_seq
    }

    /// Returns the number of currently queued un-drained events.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending.len()
    }
}

impl SharbhDesktopView {
    /// Drains coalesced push events from `chat_stream` into `chat_timeline`.
    pub fn drain_chat_stream_into_timeline(&mut self) -> CoalescedChatBatch {
        let batch = self.chat_stream.drain_batch();
        for ev in &batch.events {
            match &ev.kind {
                ChatStreamEventKind::TextDelta { text } => {
                    self.chat_composer_model.set_streaming(true);
                    self.chat_turn_streamed_delta = true;
                    self.chat_timeline.push_delta(text);
                }
                ChatStreamEventKind::ReasoningDelta { text } => {
                    self.chat_composer_model.set_streaming(true);
                    let _ = self.chat_timeline.push_thinking("Thinking", text);
                }
                ChatStreamEventKind::ToolCallStart { call_id, name, .. } => {
                    self.chat_composer_model.set_streaming(true);
                    // The tool name comes from an outside program: clean control and invisible
                    // characters and cap the length with the shared title sanitizer.
                    let title =
                        crate::opencode_desk::OpenCodeDeskState::sanitize_session_title(name)
                            .unwrap_or_default();
                    let _ = self.chat_timeline.upsert_tool_start(
                        ev.turn_id.clone(),
                        call_id.clone(),
                        title,
                    );
                }
                ChatStreamEventKind::ToolCallOutput {
                    call_id,
                    inline_output,
                    cas_digest,
                    total_bytes,
                } => {
                    let body = inline_output
                        .clone()
                        .unwrap_or_else(|| format!("[spilled to CAS: {total_bytes} B]"));
                    let _ = self.chat_timeline.set_tool_output_for_call(
                        ev.turn_id.clone(),
                        call_id.clone(),
                        body,
                        cas_digest.clone(),
                        *total_bytes,
                    );
                }
                ChatStreamEventKind::ToolCallDone { call_id, ok } => {
                    let _ = self
                        .chat_timeline
                        .finish_tool_call(&ev.turn_id, call_id, *ok);
                }
                ChatStreamEventKind::TurnCompleted { .. } => {
                    self.chat_composer_model.set_streaming(false);
                    self.chat_timeline.finalize_completed_turn(&ev.turn_id);
                    self.chat_timeline.seal_turn();
                    self.last_chat_error = None;
                }
                ChatStreamEventKind::TurnCancelled => {
                    self.chat_composer_model.set_streaming(false);
                    self.chat_timeline.stop_turn_tool_rows(&ev.turn_id);
                    self.chat_timeline.seal_turn();
                }
                ChatStreamEventKind::TurnFailed { code, message } => {
                    self.chat_composer_model.set_streaming(false);
                    self.chat_timeline.stop_turn_tool_rows(&ev.turn_id);
                    self.chat_timeline.seal_turn();
                    self.last_chat_error = Some(crate::gpui_app::ChatTurnErrorBanner {
                        code: *code,
                        message: message.clone(),
                        turn_id: (!ev.turn_id.is_empty()).then(|| ev.turn_id.clone()),
                        allow_local_secret_override: false,
                    });
                    self.status_message = format!("{}: {}", code.recovery_label(), message);
                }
                ChatStreamEventKind::ApprovalRequired {
                    approval_id,
                    summary,
                } => {
                    let clean_id =
                        crate::gpui::daemon_bridge::scrub_mcp_text_bounded(approval_id, 96);
                    let clean_summary =
                        crate::gpui::daemon_bridge::scrub_mcp_text_bounded(summary, 240);
                    let _ = self
                        .chat_timeline
                        .push_thinking("Approval required", format!("{clean_id}: {clean_summary}"));
                    self.status_message =
                        format!("Approval required ({clean_id}): {clean_summary}");
                    self.mark_region_dirty(srx_kit::PartRegion::TopBar);
                    self.mark_region_dirty(srx_kit::PartRegion::MainStage);
                    if !self.shell.is_kiosk_tv() && !self.approval_capsule_open {
                        self.open_approval_capsule();
                    }
                }
                _ => {}
            }
        }
        batch
    }

    /// Enables strict main-thread IPC assertions in debug and test builds.
    pub fn enable_chat_stream_guard(&self) {
        enable_strict_main_thread_ipc_guard();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{BackendDriver, MockEchoBackendDriver};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn text_ev(seq: u64, delta: &str) -> ChatStreamEvent {
        ChatStreamEvent {
            seq,
            session_id: "s-1".to_owned(),
            turn_id: "t-1".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: ChatStreamEventKind::TextDelta {
                text: delta.to_owned(),
            },
        }
    }

    #[test]
    fn coalesces_deltas_caps_ring_and_respects_dormant_and_elapsed_timer() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_cb = Arc::clone(&wakes);
        let coord = ChatStreamCoordinator::new(
            24,
            Some(Arc::new(move || {
                wakes_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );

        assert!(coord.push_event(text_ev(1, "a"), 100));
        assert!(!coord.push_event(text_ev(2, "b"), 110));
        assert!(!coord.push_event(text_ev(3, "c"), 120));
        assert!(coord.push_event(text_ev(4, "d"), 125));
        assert_eq!(wakes.load(Ordering::SeqCst), 2);
        assert_eq!(coord.last_seq(), 4);

        let batch = coord.drain_batch();
        assert_eq!(batch.events.len(), 4);

        // Dormant0Hz suppresses routine deltas while allowing urgent errors/resets.
        coord.set_visibility(true, false);
        assert!(!coord.push_event(text_ev(5, "idle"), 500));
        assert!(!coord.allow_elapsed_timer_tick(2_000));
        assert!(coord.push_event(
            ChatStreamEvent {
                seq: 6,
                session_id: "s-1".to_owned(),
                turn_id: "t-1".to_owned(),
                trust_tier: srx_proto::BackendTrustTier::NativeLocal,
                kind: ChatStreamEventKind::SnapshotReset { latest_seq: 6 },
            },
            501,
        ));
        let reset_batch = coord.drain_batch();
        assert!(reset_batch.saw_snapshot_reset);
        assert_eq!(reset_batch.events.len(), 1);

        // Unoccluded elapsed timer ticks at most once per second.
        coord.set_visibility(false, false);
        assert!(coord.allow_elapsed_timer_tick(1_000));
        assert!(!coord.allow_elapsed_timer_tick(1_500));
        assert!(coord.allow_elapsed_timer_tick(2_000));
        coord.set_visibility(false, true);
        assert!(!coord.allow_elapsed_timer_tick(5_000));
    }

    #[test]
    fn coordinator_bridges_mock_echo_backend_driver() {
        let coord = ChatStreamCoordinator::new(CHAT_COALESCE_DEFAULT_MS, None);
        let coord_cb = coord.clone();
        let driver = MockEchoBackendDriver::new();
        driver
            .subscribe_events(
                0,
                Box::new(move |ev| {
                    let _ = coord_cb.push_event(ev, 0);
                }),
                None,
            )
            .unwrap_or_else(|e| panic!("subscribe: {e}"));
        let _ = driver
            .start_turn(&srx_proto::ChatPromptReq {
                session_id: "s-1".to_owned(),
                prompt: "hello".to_owned(),
                delivery: srx_proto::InboxDeliveryMode::Steer,
                agent_mode: "build".to_owned(),
                model_id: None,
                attachments: Vec::new(),
                btw: false,
            })
            .unwrap_or_else(|e| panic!("send: {e}"));
        let batch = coord.drain_batch();
        assert!(!batch.events.is_empty());
    }

    #[test]
    fn approval_required_stream_event_updates_timeline_status_and_opens_capsule_unless_kiosk() {
        let secret = format!("{}{}", "ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        let make_ev = || ChatStreamEvent {
            seq: 10,
            session_id: "s-1".to_owned(),
            turn_id: "t-1".to_owned(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: ChatStreamEventKind::ApprovalRequired {
                approval_id: "apr-1\u{0007}".to_owned(),
                summary: format!("run_command: echo {secret}"),
            },
        };

        let mut view =
            SharbhDesktopView::new(None, false, srx_icons::theme::ThemeId::SharbhDark, false);
        let _ = view.chat_stream.push_event(make_ev(), 0);
        let batch = view.drain_chat_stream_into_timeline();
        assert!(batch.saw_approval_or_error);
        assert!(view.approval_capsule_open);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert!(
            !view.status_message.contains("ghp_"),
            "secret leaked in status_message: {}",
            view.status_message
        );
        assert!(view.status_message.contains("Approval required"));

        let mut kiosk =
            SharbhDesktopView::new(None, true, srx_icons::theme::ThemeId::SharbhDark, false);
        let _ = kiosk.chat_stream.push_event(make_ev(), 0);
        let _ = kiosk.drain_chat_stream_into_timeline();
        assert!(!kiosk.approval_capsule_open);
    }
}

#[cfg(test)]
mod tool_row_drain_tests {
    use crate::gpui::markdown::{MarkdownBlock, ToolRowStatus};
    use crate::gpui_app::SharbhDesktopView;
    use srx_icons::theme::ThemeId;
    use srx_proto::{BackendTrustTier, ChatStreamEvent, ChatStreamEventKind};

    /// Real ACP tool events recorded by `srx-agent` `tests/acp_tool_events_record.rs`.
    const FIXTURE: &str = include_str!("testdata/acp_tool_events.jsonl");
    /// Real ACP events that re-use a call id across turns, send an empty id, and complete a turn
    /// with no `tool/done`. Recorded by the same `srx-agent` test.
    const FIXTURE_TURNS: &str = include_str!("testdata/acp_tool_events_turns.jsonl");

    fn parse_events(fixture: &str) -> Vec<ChatStreamEvent> {
        fixture
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("parse event: {e}")))
            .collect()
    }

    fn recorded_events() -> Vec<ChatStreamEvent> {
        parse_events(FIXTURE)
    }

    fn recorded_turn_events() -> Vec<ChatStreamEvent> {
        parse_events(FIXTURE_TURNS)
    }

    fn new_view() -> SharbhDesktopView {
        SharbhDesktopView::new(None, false, ThemeId::SharbhDark, false)
    }

    fn feed(view: &mut SharbhDesktopView, events: &[ChatStreamEvent]) {
        for ev in events {
            let _ = view.chat_stream.push_event(ev.clone(), 1_000);
        }
        let _ = view.drain_chat_stream_into_timeline();
    }

    fn tool_row(view: &SharbhDesktopView, idx: usize) -> (ToolRowStatus, String, bool, u64) {
        match view.chat_timeline.block_at(idx) {
            Some(MarkdownBlock::ToolRow {
                status,
                title,
                cas_digest,
                total_bytes,
                ..
            }) => (*status, title.clone(), cas_digest.is_some(), *total_bytes),
            other => panic!("expected ToolRow at {idx}, got {other:?}"),
        }
    }

    fn tool_output(view: &SharbhDesktopView, idx: usize) -> String {
        match view.chat_timeline.block_at(idx) {
            Some(MarkdownBlock::ToolRow { output, .. }) => output.clone(),
            other => panic!("expected ToolRow at {idx}, got {other:?}"),
        }
    }

    // Two tools with the same name in one turn stay two rows; the finished row keeps the name,
    // and an over-limit output spills to CAS.
    #[test]
    fn run_finish_same_name_and_spill() {
        let ev = recorded_events();
        let mut view = new_view();
        feed(&mut view, &ev[0..=6]);
        assert_eq!(view.chat_timeline.block_count(), 3);

        let (s0, t0, cas0, _) = tool_row(&view, 0);
        assert_eq!(s0, ToolRowStatus::Ok);
        assert_eq!(t0, "read_file");
        assert!(!cas0);

        let (s1, t1, cas1, bytes1) = tool_row(&view, 1);
        assert_eq!(s1, ToolRowStatus::Failed);
        assert_eq!(t1, "read_file");
        assert!(cas1);
        assert_eq!(bytes1, 5_000);

        let (s2, t2, _, _) = tool_row(&view, 2);
        assert_eq!(s2, ToolRowStatus::Running);
        assert_eq!(t2, "grep");
    }

    // The start row becomes the finished row in place: no new rows across output and done, so the
    // list length never changes and the scroll position holds.
    #[test]
    fn same_row_updates_in_place_keeping_scroll() {
        let ev = recorded_events();
        let mut view = new_view();

        feed(&mut view, &ev[0..=0]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Running);

        feed(&mut view, &ev[1..=1]);
        assert_eq!(view.chat_timeline.block_count(), 1);

        feed(&mut view, &ev[2..=2]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Ok);
    }

    // A tool that never answers, then Stop: the cancelled turn closes the open row.
    #[test]
    fn no_answer_then_stop_closes_row() {
        let ev = recorded_events();
        let mut view = new_view();
        feed(&mut view, &ev[4..=4]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Running);
        feed(&mut view, &ev[7..=7]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Stopped);
    }

    // A failed turn closes every open row and raises the error banner.
    #[test]
    fn failed_turn_closes_open_rows() {
        let ev = recorded_events();
        let mut view = new_view();
        feed(&mut view, &ev[0..=0]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Running);
        feed(&mut view, &ev[8..=8]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Stopped);
        assert!(view.last_chat_error.is_some());
    }

    // A lost srxd connection mid-answer reuses the StreamReset terminal state: the open tool row
    // stops, the turn seals, and the banner offers the existing "Reload Session" recovery action.
    #[test]
    fn stream_reset_closes_row_and_offers_reload() {
        let ev = recorded_events();
        let mut view = new_view();
        feed(&mut view, &ev[0..=0]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Running);

        let reset = ChatStreamEvent {
            seq: ev[0].seq + 1,
            session_id: ev[0].session_id.clone(),
            turn_id: ev[0].turn_id.clone(),
            trust_tier: srx_proto::BackendTrustTier::NativeLocal,
            kind: srx_proto::ChatStreamEventKind::TurnFailed {
                code: srx_proto::ChatErrorCode::StreamReset,
                message: "Lost connection to srxd mid-answer.".to_owned(),
            },
        };
        feed(&mut view, std::slice::from_ref(&reset));

        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Stopped);
        let Some(banner) = view.last_chat_error.as_ref() else {
            panic!("expected a StreamReset banner");
        };
        assert_eq!(banner.code, srx_proto::ChatErrorCode::StreamReset);
        assert_eq!(
            srx_proto::ChatErrorCode::StreamReset.recovery_label(),
            "Reload Session"
        );
        assert!(
            view.status_message.contains("Reload Session"),
            "status should surface the recovery action: {}",
            view.status_message
        );
    }

    // Replaying the whole turn, as a stream resync or a history reload does, makes no second rows.
    #[test]
    fn replay_makes_no_double_rows() {
        let ev = recorded_events();
        let mut view = new_view();
        feed(&mut view, &ev[0..=6]);
        assert_eq!(view.chat_timeline.block_count(), 3);
        feed(&mut view, &ev[0..=6]);
        assert_eq!(view.chat_timeline.block_count(), 3);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Ok);
        assert_eq!(tool_row(&view, 1).0, ToolRowStatus::Failed);
        assert_eq!(tool_row(&view, 2).0, ToolRowStatus::Running);
    }

    // A session change mid-turn and back keeps the one open row, which still finishes correctly.
    #[test]
    fn survives_session_switch_and_back() {
        let ev = recorded_events();
        let mut view = new_view();
        feed(&mut view, &ev[0..=0]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert!(!view.oc.begin_session_switch("s-other"));
        assert!(!view.oc.begin_session_switch("s-acp"));
        feed(&mut view, &ev[2..=2]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Ok);
    }

    // An outside program may re-use a call id in each turn, so a tool in turn two must not change
    // turn one's finished row far above. Keyed by (turn id, call id), the same id in two turns
    // makes two rows, each with its own output. A full replay, as a resync or a history reload
    // does, still makes no second rows, because each event matches its own turn's row.
    #[test]
    fn reused_id_across_turns_makes_two_rows_and_replay_adds_none() {
        let ev = recorded_turn_events();
        let mut view = new_view();

        feed(&mut view, &ev[0..=7]);
        assert_eq!(view.chat_timeline.block_count(), 2);
        assert_eq!(tool_row(&view, 0).1, "read_file");
        assert_eq!(tool_output(&view, 0), "lines of turn one");
        assert_eq!(tool_row(&view, 1).1, "write_file");
        assert_eq!(tool_output(&view, 1), "bytes of turn two");

        // Replay the whole stream: the row count and each output hold.
        feed(&mut view, &ev[0..=7]);
        assert_eq!(view.chat_timeline.block_count(), 2);
        assert_eq!(tool_output(&view, 0), "lines of turn one");
        assert_eq!(tool_output(&view, 1), "bytes of turn two");
    }

    // A program that sends an empty call id for a tool's start, output and done keeps one row, not
    // two. The empty id still correlates inside its own turn, so the output lands on the start row.
    #[test]
    fn empty_id_tool_stays_one_row() {
        let ev = recorded_turn_events();
        let mut view = new_view();
        feed(&mut view, &ev[8..=11]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        let (status, title, _, _) = tool_row(&view, 0);
        assert_eq!(status, ToolRowStatus::Ok);
        assert_eq!(title, "cat");
        assert_eq!(tool_output(&view, 0), "empty-id output");
    }

    // A completed turn that sent no done leaves no row at running: a row with no output becomes
    // stopped.
    #[test]
    fn completed_turn_closes_running_row_without_output_as_stopped() {
        let ev = recorded_turn_events();
        let mut view = new_view();
        feed(&mut view, &ev[12..=12]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Running);
        feed(&mut view, &ev[13..=13]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Stopped);
    }

    // A completed turn that sent output but no done closes the row as done, not stopped.
    #[test]
    fn completed_turn_closes_running_row_with_output_as_done() {
        let ev = recorded_turn_events();
        let mut view = new_view();
        feed(&mut view, &ev[14..=15]);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Running);
        feed(&mut view, &ev[16..=16]);
        assert_eq!(view.chat_timeline.block_count(), 1);
        assert_eq!(tool_row(&view, 0).0, ToolRowStatus::Ok);
        assert_eq!(tool_output(&view, 0), "partial bytes");
    }

    fn ev(seq: u64, turn: &str, kind: ChatStreamEventKind) -> ChatStreamEvent {
        ChatStreamEvent {
            seq,
            session_id: "s-1".to_owned(),
            turn_id: turn.to_owned(),
            trust_tier: BackendTrustTier::NativeLocal,
            kind,
        }
    }

    fn text(seq: u64, body: &str) -> ChatStreamEvent {
        ev(
            seq,
            "t-1",
            ChatStreamEventKind::TextDelta {
                text: body.to_owned(),
            },
        )
    }

    fn start(seq: u64, call_id: &str, name: &str) -> ChatStreamEvent {
        ev(
            seq,
            "t-1",
            ChatStreamEventKind::ToolCallStart {
                call_id: call_id.to_owned(),
                name: name.to_owned(),
                args_preview: String::new(),
            },
        )
    }

    fn completed(seq: u64) -> ChatStreamEvent {
        ev(
            seq,
            "t-1",
            ChatStreamEventKind::TurnCompleted {
                tokens_in: 0,
                tokens_out: 0,
                ttft_ms: 0,
            },
        )
    }

    fn para_text(view: &SharbhDesktopView, idx: usize) -> String {
        match view.chat_timeline.block_at(idx) {
            Some(MarkdownBlock::Paragraph { text, .. }) => text.clone(),
            other => panic!("expected Paragraph at {idx}, got {other:?}"),
        }
    }

    // The daemon streams text, a tool call, then more text in one turn. The tool row must render
    // below the earlier text and above the later text. No text repeats and none drops.
    #[test]
    fn text_then_tool_then_text_keeps_write_order() {
        let seq = [
            text(1, "I will look at the file."),
            start(2, "c-1", "read_file"),
            ev(
                3,
                "t-1",
                ChatStreamEventKind::ToolCallOutput {
                    call_id: "c-1".to_owned(),
                    inline_output: Some("file body".to_owned()),
                    cas_digest: None,
                    total_bytes: 9,
                },
            ),
            ev(
                4,
                "t-1",
                ChatStreamEventKind::ToolCallDone {
                    call_id: "c-1".to_owned(),
                    ok: true,
                },
            ),
            text(5, "Here is the answer."),
            completed(6),
        ];
        let mut view = new_view();
        feed(&mut view, &seq);
        assert_eq!(view.chat_timeline.block_count(), 3);
        assert_eq!(para_text(&view, 0), "I will look at the file.");
        let (status, title, _, _) = tool_row(&view, 1);
        assert_eq!(status, ToolRowStatus::Ok);
        assert_eq!(title, "read_file");
        assert_eq!(para_text(&view, 2), "Here is the answer.");
    }

    // Two tool calls after one line of text both stay below that text, in call order.
    #[test]
    fn two_tools_after_text_stay_below_it() {
        let seq = [
            text(1, "Let me check two things."),
            start(2, "c-1", "read_file"),
            start(3, "c-2", "grep"),
            completed(4),
        ];
        let mut view = new_view();
        feed(&mut view, &seq);
        assert_eq!(view.chat_timeline.block_count(), 3);
        assert_eq!(para_text(&view, 0), "Let me check two things.");
        assert_eq!(tool_row(&view, 1).1, "read_file");
        assert_eq!(tool_row(&view, 2).1, "grep");
    }

    // A cancelled turn keeps the earlier text above the stopped tool row.
    #[test]
    fn cancelled_turn_keeps_text_above_tool() {
        let seq = [
            text(1, "Working on it."),
            start(2, "c-1", "sleep"),
            ev(3, "t-1", ChatStreamEventKind::TurnCancelled),
        ];
        let mut view = new_view();
        feed(&mut view, &seq);
        assert_eq!(view.chat_timeline.block_count(), 2);
        assert_eq!(para_text(&view, 0), "Working on it.");
        assert_eq!(tool_row(&view, 1).0, ToolRowStatus::Stopped);
    }

    // An open code fence before a tool call stays one fence, never two broken halves.
    #[test]
    fn open_code_fence_before_tool_is_not_split() {
        let seq = [
            text(1, "Here:\n```rust\nlet x = 1;"),
            start(2, "c-1", "read_file"),
            text(3, "\nlet y = 2;\n```\n"),
            completed(4),
        ];
        let mut view = new_view();
        feed(&mut view, &seq);
        let fences = (0..view.chat_timeline.block_count())
            .filter(|&i| {
                matches!(
                    view.chat_timeline.block_at(i),
                    Some(MarkdownBlock::CodeFence { .. })
                )
            })
            .count();
        assert_eq!(fences, 1, "open fence must not split into two halves");
    }
}
