#![allow(clippy::all)]
//! Live `srxd` test: a chat turn that finishes AFTER the user switched to another
//! chat must not overwrite the chat now on screen. The completion closures in
//! `oc_send_prompt`/`oc_create_and_send_prompt` applied `view.oc.nodes` for their own
//! session with no check that it is still the active one, so a late turn clobbered the
//! open chat (and the create path yanked the user back). The daemon + loopback model are
//! real; the model answers only after the test releases it, so the switch lands mid-turn.

#[cfg(all(unix, feature = "gpui-screenshot"))]
mod desktop_chat_switch_tests {
    use srx_icons::theme::ThemeId;
    use srx_ui::DesktopDaemonClient;
    use srx_ui::gpui_app::SharbhDesktopView;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-{tag}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    fn find_srxd() -> PathBuf {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        for a in exe.ancestors() {
            let c = a.join("srxd");
            if c.is_file() {
                return c;
            }
        }
        panic!("missing sibling srxd binary (run `cargo build -p srxd --no-default-features`)");
    }

    fn spawn_srxd_with_model(state_dir: &PathBuf, work_dir: &PathBuf, model_port: u16) -> Child {
        let child = Command::new(find_srxd())
            .args(["--state-dir"])
            .arg(state_dir)
            .args(["--workspace"])
            .arg(work_dir)
            .env("SRX_LLM_HOST", "127.0.0.1")
            .env("SRX_LLM_PORT", model_port.to_string())
            .env("SRX_LLM_PROTOCOL", "openai")
            .spawn()
            .unwrap_or_else(|e| panic!("spawn srxd: {e}"));
        // Wait until srxd actually answers an RPC, not just until the socket file appears,
        // so a slow start under load never makes the first client call fail with a refusal.
        let dl = Instant::now() + Duration::from_secs(20);
        let mut ready = false;
        while Instant::now() < dl {
            if state_dir.join("client.sock").exists()
                && DesktopDaemonClient::new(state_dir.clone())
                    .list_chat_sessions()
                    .is_ok()
            {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "srxd did not become ready");
        child
    }

    // Kills srxd by its own Child handle (its PID) on scope exit, including a panic, so a
    // failing assertion never leaks the daemon. Never match processes by name or pattern.
    struct SrxdGuard(Option<Child>);
    impl Drop for SrxdGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    fn build_view(state_dir: &PathBuf, work_dir: &PathBuf) -> SharbhDesktopView {
        let mut view = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        for _ in 0..20 {
            let _ = view.drain_daemon_worker_responses();
            thread::sleep(Duration::from_millis(25));
        }
        view
    }

    fn drain_until(
        view: &mut SharbhDesktopView,
        mut done: impl FnMut(&SharbhDesktopView) -> bool,
        secs: u64,
    ) {
        let dl = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < dl {
            let _ = view.drain_daemon_worker_responses();
            if done(view) {
                return;
            }
            thread::sleep(Duration::from_millis(40));
        }
    }

    // A loopback "model" srx-agent dials. It reads the request, signals the turn is in
    // flight, waits for the test to release it, then returns one final-text SSE answer.
    // Holding the answer lets the test switch chats while srxd's turn for chat A still runs.
    fn spawn_gated_model(
        hit: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
    ) -> u16 {
        let model = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind model: {e}"));
        let port = model
            .local_addr()
            .unwrap_or_else(|e| panic!("model addr: {e}"))
            .port();
        let _ = model.set_nonblocking(true);
        thread::spawn(move || {
            let dl = Instant::now() + Duration::from_secs(30);
            while !stop.load(Ordering::Acquire) && Instant::now() < dl {
                match model.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
                        // Read the request headers (and body, best effort) so srx-agent's
                        // write completes before we answer.
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 2048];
                        let rdl = Instant::now() + Duration::from_secs(3);
                        while Instant::now() < rdl {
                            match sock.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    raw.extend_from_slice(&buf[..n]);
                                    if raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() > 64 {
                                        // Headers seen plus some body; enough to answer.
                                        break;
                                    }
                                }
                                Err(_) => {
                                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        let is_chat = raw
                            .windows(b"chat/completions".len())
                            .any(|w| w == b"chat/completions");
                        if !is_chat {
                            let _ = sock.write_all(
                                b"HTTP/1.1 200 OK
Content-Type: application/json
Connection: close

{}",
                            );
                            continue;
                        }
                        hit.store(true, Ordering::Release);
                        // Hold the answer until the test switches chats.
                        while !release.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(20));
                        }
                        let sse = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/event-stream\r\n",
                            "Connection: close\r\n\r\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"done A\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2,\"input_tokens\":1,\"output_tokens\":1}}\n\n",
                            "data: [DONE]\n\n",
                        );
                        let _ = sock.write_all(sse.as_bytes());
                        let _ = sock.flush();
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        port
    }

    #[test]
    fn turn_finishing_after_a_chat_switch_does_not_clobber_the_open_chat() {
        let hit = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let port = spawn_gated_model(Arc::clone(&hit), Arc::clone(&release), Arc::clone(&stop));

        let state_dir = temp_dir("switch-s");
        let work_dir = temp_dir("switch-w");
        let _srxd = SrxdGuard(Some(spawn_srxd_with_model(&state_dir, &work_dir, port)));

        // Two real chats, created without any model call.
        let client = DesktopDaemonClient::new(state_dir.clone());
        let a = client
            .create_chat_session(&srx_proto::ChatSessionCreateReq::default())
            .unwrap_or_else(|e| panic!("create A: {e}"))
            .session_id;
        let b = client
            .create_chat_session(&srx_proto::ChatSessionCreateReq::default())
            .unwrap_or_else(|e| panic!("create B: {e}"))
            .session_id;

        let mut view = build_view(&state_dir, &work_dir);

        // Open chat A and send a prompt; the turn blocks in the gated model.
        view.oc.active_session_id = Some(a.clone());
        view.oc.mutations_locked_until_refresh = false;
        view.oc.chat_composer.input = "hello from A".to_owned();
        view.submit_chat_composer_live();

        // Wait until srx-agent dials the model: the turn for A is in flight on srxd.
        let dl = Instant::now() + Duration::from_secs(20);
        while !hit.load(Ordering::Acquire) && Instant::now() < dl {
            let _ = view.drain_daemon_worker_responses();
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            hit.load(Ordering::Acquire),
            "the turn for chat A reached the model (in flight) before the switch"
        );

        // The user switches to the empty chat B while A's turn still runs.
        view.oc_switch_session(b.clone());
        drain_until(
            &mut view,
            |v| v.status_message.contains(&format!("Synced session {b}")),
            10,
        );
        assert_eq!(
            view.oc.active_session_id.as_deref(),
            Some(b.as_str()),
            "the open chat is B after the switch"
        );
        assert!(
            view.oc.nodes.is_empty(),
            "chat B starts empty; nodes={}",
            view.oc.nodes.len()
        );

        // Let A's turn finish. Wait until the daemon recorded A's turn, then pump the
        // worker queue so A's completion closure is applied.
        release.store(true, Ordering::Release);
        let probe = DesktopDaemonClient::new(state_dir.clone());
        let dl = Instant::now() + Duration::from_secs(20);
        let mut a_done = false;
        while !a_done && Instant::now() < dl {
            let _ = view.drain_daemon_worker_responses();
            a_done = probe
                .get_chat_session(&a)
                .map(|d| !d.nodes.is_empty())
                .unwrap_or(false);
            thread::sleep(Duration::from_millis(40));
        }
        assert!(a_done, "the daemon finished chat A's turn");
        // Drain so A's completion closure is applied to the view before we check it.
        for _ in 0..40 {
            let _ = view.drain_daemon_worker_responses();
            thread::sleep(Duration::from_millis(30));
        }

        // The open chat (B) must be untouched: A's finished turn must not overwrite it,
        // and must not drag the user back to A.
        assert_eq!(
            view.oc.active_session_id.as_deref(),
            Some(b.as_str()),
            "a turn that finished after the switch dragged the user back to A"
        );
        assert!(
            view.oc.nodes.is_empty(),
            "a turn that finished after the switch overwrote chat B with A's {} nodes",
            view.oc.nodes.len()
        );

        stop.store(true, Ordering::Release);
    }

    // The same bug on the create path: the first message of a brand-new chat forced the
    // view back to that chat when its turn finished, even after the user moved to another
    // chat. A turn that finishes after a switch must not drag the user back.
    #[test]
    fn created_chat_turn_finishing_after_a_switch_does_not_drag_the_user_back() {
        let hit = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let port = spawn_gated_model(Arc::clone(&hit), Arc::clone(&release), Arc::clone(&stop));

        let state_dir = temp_dir("create-s");
        let work_dir = temp_dir("create-w");
        let _srxd = SrxdGuard(Some(spawn_srxd_with_model(&state_dir, &work_dir, port)));

        // One existing chat to switch to.
        let b = DesktopDaemonClient::new(state_dir.clone())
            .create_chat_session(&srx_proto::ChatSessionCreateReq::default())
            .unwrap_or_else(|e| panic!("create B: {e}"))
            .session_id;

        let mut view = build_view(&state_dir, &work_dir);

        // No active chat: the first message creates a new chat and starts its turn.
        view.oc.active_session_id = None;
        view.oc.mutations_locked_until_refresh = false;
        view.oc.chat_composer.input = "hello new chat".to_owned();
        view.submit_chat_composer_live();

        let dl = Instant::now() + Duration::from_secs(20);
        while !hit.load(Ordering::Acquire) && Instant::now() < dl {
            let _ = view.drain_daemon_worker_responses();
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            hit.load(Ordering::Acquire),
            "the new chat's turn reached the model before the switch"
        );

        // The user moves to the existing chat B while the new chat's turn runs.
        view.oc_switch_session(b.clone());
        drain_until(
            &mut view,
            |v| v.status_message.contains(&format!("Synced session {b}")),
            10,
        );
        assert_eq!(
            view.oc.active_session_id.as_deref(),
            Some(b.as_str()),
            "the open chat is B after the switch"
        );
        let sessions_before = view.oc.sessions.len();

        // Let the new chat's turn finish.
        release.store(true, Ordering::Release);
        drain_until(&mut view, |v| v.oc.sessions.len() > sessions_before, 20);
        for _ in 0..20 {
            let _ = view.drain_daemon_worker_responses();
            thread::sleep(Duration::from_millis(30));
        }

        // The finished new-chat turn must not drag the user back or overwrite chat B.
        assert_eq!(
            view.oc.active_session_id.as_deref(),
            Some(b.as_str()),
            "a new chat whose turn finished after the switch dragged the user back"
        );
        assert!(
            view.oc.nodes.is_empty(),
            "the finished new-chat turn overwrote chat B with its {} nodes",
            view.oc.nodes.len()
        );

        stop.store(true, Ordering::Release);
    }
}
