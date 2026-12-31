#![allow(clippy::all)]
//! Live `srxd` tests: the desktop composer keeps a prompt the daemon did not accept,
//! refuses an oversized prompt before the send, returns a kept prompt to its session, and
//! does NOT refill the composer when the connection drops after srxd accepted the turn.

#[cfg(all(unix, feature = "gpui-screenshot"))]
mod desktop_keep_prompt_tests {
    use srx_icons::theme::ThemeId;
    use srx_ui::DesktopDaemonClient;
    use srx_ui::gpui_app::SharbhDesktopView;
    use std::io::Read;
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

    fn spawn_srxd(state_dir: &PathBuf, work_dir: &PathBuf) -> Child {
        let child = Command::new(find_srxd())
            .args(["--state-dir"])
            .arg(state_dir)
            .args(["--workspace"])
            .arg(work_dir)
            .spawn()
            .unwrap_or_else(|e| panic!("spawn srxd: {e}"));
        let sock = state_dir.join("client.sock");
        let dl = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < dl {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");
        child
    }

    // A real srxd pointed at a loopback "model" endpoint, so a turn blocks in the live model
    // call (srx-agent dials `127.0.0.1:model_port`) until we kill srxd mid-turn.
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
        let sock = state_dir.join("client.sock");
        let dl = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < dl {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");
        child
    }

    fn kill(mut c: Child) {
        let _ = c.kill();
        let _ = c.wait();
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

    #[test]
    fn oversize_prompt_is_refused_before_send_and_kept() {
        let state_dir = temp_dir("keep-ov-s");
        let work_dir = temp_dir("keep-ov-w");
        let srxd = spawn_srxd(&state_dir, &work_dir);
        let mut view = build_view(&state_dir, &work_dir);

        // 70 KB prompt: over the 64 KiB client frame cap once JSON-escaped.
        let big = "a".repeat(70_000);
        view.oc.active_session_id = None;
        view.oc.chat_composer.input = big.clone();
        view.submit_chat_composer_live();
        assert_eq!(
            view.oc.chat_composer.input, big,
            "oversize prompt stays in the composer"
        );
        assert!(
            view.status_message
                .contains("prompt too large for the local daemon"),
            "uses the #1860 wording; status={}",
            view.status_message
        );
        assert!(
            !view.status_message.contains("SHM_REF"),
            "no SHM_REF text; status={}",
            view.status_message
        );

        // A /btw oversize prompt keeps its prefix so a resend stays read-only.
        view.status_message.clear();
        view.oc.active_session_id = None;
        view.oc.chat_composer.input = format!("/btw {big}");
        view.submit_chat_composer_live();
        assert!(
            view.oc.chat_composer.input.starts_with("/btw "),
            "btw prefix kept"
        );
        assert!(view.oc.chat_composer.input.contains(&big), "btw body kept");
        assert!(
            view.status_message
                .contains("prompt too large for the local daemon")
        );

        kill(srxd);
    }

    #[test]
    fn pre_accept_send_failure_keeps_prompt_in_composer() {
        let state_dir = temp_dir("keep-fail-s");
        let work_dir = temp_dir("keep-fail-w");
        let srxd = spawn_srxd(&state_dir, &work_dir);
        let mut view = build_view(&state_dir, &work_dir);

        view.oc.chat_composer.input = "hello".to_owned();
        view.submit_chat_composer_live();
        drain_until(&mut view, |v| v.oc.active_session_id.is_some(), 10);
        assert!(
            view.oc.active_session_id.is_some(),
            "a live session was created"
        );

        // Drop srxd so the next send fails before the daemon accepts it.
        kill(srxd);
        view.oc.mutations_locked_until_refresh = false;
        let msg = "this should not be lost".to_owned();
        view.oc.chat_composer.input = msg.clone();
        view.submit_chat_composer_live();
        drain_until(
            &mut view,
            |v| v.status_message.contains("Prompt failed"),
            10,
        );
        assert_eq!(
            view.oc.chat_composer.input, msg,
            "failed send restored the prompt; status={}",
            view.status_message
        );
        assert!(
            view.status_message.contains("message kept"),
            "status={}",
            view.status_message
        );
    }

    #[test]
    fn failed_prompt_returns_to_its_own_session() {
        let state_dir = temp_dir("keep-sess-s");
        let work_dir = temp_dir("keep-sess-w");
        let srxd = spawn_srxd(&state_dir, &work_dir);
        let mut view = build_view(&state_dir, &work_dir);

        view.oc.chat_composer.input = "start A".to_owned();
        view.submit_chat_composer_live();
        drain_until(&mut view, |v| v.oc.active_session_id.is_some(), 10);
        let a = view
            .oc
            .active_session_id
            .clone()
            .unwrap_or_else(|| panic!("session A"));

        kill(srxd);
        view.oc.active_session_id = Some(a.clone());
        view.oc.mutations_locked_until_refresh = false;
        let p = "prompt meant for session A".to_owned();
        view.oc.chat_composer.input = p.clone();
        view.submit_chat_composer_live();
        // The user moves to another session before the failure lands.
        view.oc.active_session_id = Some("other-session".to_owned());
        drain_until(
            &mut view,
            |v| v.status_message.contains("Prompt failed"),
            10,
        );
        assert!(
            view.oc.chat_composer.input.is_empty(),
            "the other session's composer stays empty; input={}",
            view.oc.chat_composer.input
        );

        // Returning to A restores its kept prompt, not into the other session.
        view.oc_switch_session(a.clone());
        assert_eq!(
            view.oc.chat_composer.input, p,
            "switching back to A restored its kept prompt"
        );
    }

    // A connection lost AFTER srxd accepted the prompt (the turn may already have run tools) must
    // NOT return the text to the composer, because a resend could repeat the actions. It shows the
    // StreamReset reload banner and keeps the text reachable through `last_submitted_prompt`.
    #[test]
    fn midturn_disconnect_does_not_restore_and_shows_stream_reset() {
        // Loopback "model" srx-agent dials: accept once, signal the turn is in flight, then hang
        // (never answer) so the real srxd turn blocks until we kill srxd under it.
        let model = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind model: {e}"));
        let port = model
            .local_addr()
            .unwrap_or_else(|e| panic!("model addr: {e}"))
            .port();
        let hit = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let hit_c = Arc::clone(&hit);
        let stop_c = Arc::clone(&stop);
        let model_thread = thread::spawn(move || {
            let _ = model.set_nonblocking(true);
            let dl = Instant::now() + Duration::from_secs(25);
            while !stop_c.load(Ordering::Acquire) && Instant::now() < dl {
                match model.accept() {
                    Ok((mut sock, _)) => {
                        hit_c.store(true, Ordering::Release);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
                        let mut buf = [0u8; 1024];
                        // Hold the connection open, draining but never answering.
                        while !stop_c.load(Ordering::Acquire) {
                            let _ = sock.read(&mut buf);
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        });

        let state_dir = temp_dir("keep-mid-s");
        let work_dir = temp_dir("keep-mid-w");
        let srxd = spawn_srxd_with_model(&state_dir, &work_dir, port);

        // Create the session with a direct client so creation itself makes no model call.
        let sid = DesktopDaemonClient::new(state_dir.clone())
            .create_chat_session(&srx_proto::ChatSessionCreateReq::default())
            .unwrap_or_else(|e| panic!("create session: {e}"))
            .session_id;

        let mut view = build_view(&state_dir, &work_dir);
        view.oc.active_session_id = Some(sid.clone());
        view.oc.mutations_locked_until_refresh = false;

        let prompt = "please change files for this session".to_owned();
        view.oc.chat_composer.input = prompt.clone();
        view.submit_chat_composer_live();

        // Wait until srx-agent dials the model, which proves the turn is in flight on srxd.
        let dl = Instant::now() + Duration::from_secs(20);
        while !hit.load(Ordering::Acquire) && Instant::now() < dl {
            let _ = view.drain_daemon_worker_responses();
            thread::sleep(Duration::from_millis(40));
        }
        assert!(
            hit.load(Ordering::Acquire),
            "the srxd turn reached the model (in flight) before the cut"
        );

        // Kill srxd mid-turn: the blocking send read breaks after the request was written.
        kill(srxd);
        drain_until(
            &mut view,
            |v| {
                !v.oc.chat_composer.input.is_empty()
                    || v.status_message.contains("Reload the session")
            },
            20,
        );

        assert!(
            view.oc.chat_composer.input.is_empty(),
            "a mid-turn disconnect must NOT refill the composer; input={}",
            view.oc.chat_composer.input
        );
        assert!(
            view.status_message.contains("Reload the session"),
            "shows the StreamReset reload banner; status={}",
            view.status_message
        );
        assert!(
            !view.status_message.contains("message kept"),
            "must not take the composer-restore path; status={}",
            view.status_message
        );
        assert_eq!(
            view.last_submitted_prompt.as_deref(),
            Some(prompt.as_str()),
            "the prompt stays reachable via last_submitted_prompt"
        );

        stop.store(true, Ordering::Release);
        let _ = model_thread.join();
    }
}
