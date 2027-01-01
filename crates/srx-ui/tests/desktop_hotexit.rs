#![allow(clippy::all)]
//! Two-launch desktop hot-exit recovery through the real `SharbhDesktopView`.
//!
//! Launch 1 opens a file, makes an unsaved edit, and quits. Launch 2 must restore the draft
//! into the workbench and announce it in the status line, without the file on disk changing.

#[cfg(all(unix, feature = "gpui-screenshot"))]
mod desktop_hotexit_tests {
    use srx_icons::theme::ThemeId;
    use srx_ui::gpui_app::SharbhDesktopView;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_base(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-ui-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(err) = std::fs::create_dir_all(&dir) {
            panic!("mkdir {}: {err}", dir.display());
        }
        dir
    }

    fn dirs(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let base = temp_base(tag);
        let state = base.join("state");
        let work = base.join("work");
        for d in [&state, &work] {
            if let Err(err) = std::fs::create_dir_all(d) {
                panic!("mkdir {}: {err}", d.display());
            }
        }
        (base, state, work)
    }

    fn seed(path: PathBuf, bytes: &[u8]) {
        if let Err(err) = std::fs::write(&path, bytes) {
            panic!("seed {}: {err}", path.display());
        }
    }

    fn launch(state_dir: &std::path::Path, work_dir: &std::path::Path) -> SharbhDesktopView {
        SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.to_path_buf()),
            Some(work_dir.to_path_buf()),
            false,
            ThemeId::SharbhDark,
            false,
        )
    }

    fn edit_active(view: &mut SharbhDesktopView, rel: &str, text: &str) {
        let Some(doc) = view.workspace.active_doc.as_mut() else {
            panic!("{rel} is not the active document");
        };
        if let Err(err) = doc.insert_text_at_cursor(text, false) {
            panic!("edit {rel}: {err}");
        }
    }

    fn draft(view: &mut SharbhDesktopView, rel: &str, text: &str) {
        if let Err(err) = view.workspace.open_file(rel) {
            panic!("open {rel}: {err}");
        }
        edit_active(view, rel, text);
    }

    fn text_of(view: &SharbhDesktopView, rel: &str) -> String {
        view.workspace
            .open_docs
            .get(rel)
            .map(|d| String::from_utf8_lossy(&d.buffer.to_bytes()).into_owned())
            .unwrap_or_default()
    }

    // Two launches of the desktop app over one project: an unsaved edit in launch 1 comes back
    // in launch 2, byte for byte, with a status-line notice. This fails on code without the
    // hot-exit wiring, because launch 2 starts with an empty workbench and the default status.
    #[test]
    fn desktop_recovers_unsaved_draft_on_relaunch() {
        let base = temp_base("hotexit-relaunch");
        let state_dir = base.join("state");
        let work_dir = base.join("work");
        if let Err(err) = std::fs::create_dir_all(&state_dir) {
            panic!("state dir: {err}");
        }
        if let Err(err) = std::fs::create_dir_all(&work_dir) {
            panic!("work dir: {err}");
        }
        if let Err(err) = std::fs::write(work_dir.join("note.rs"), b"fn main() {}\n") {
            panic!("seed note.rs: {err}");
        }

        // Launch 1: open the file, type an unsaved edit, quit.
        let mut launch1 = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        if let Err(err) = launch1.workspace.open_file("note.rs") {
            panic!("open_file note.rs: {err}");
        }
        {
            let Some(doc) = launch1.workspace.active_doc.as_mut() else {
                panic!("note.rs did not become the active document");
            };
            if let Err(err) = doc.insert_text_at_cursor("// UNSAVED DRAFT\n", false) {
                panic!("insert draft: {err}");
            }
            assert!(doc.dirty, "edit must mark the document dirty");
        }
        launch1.persist_hotexit_on_quit();
        drop(launch1);

        // Launch 2: restore happens inside `with_workspace_inner`.
        let launch2 = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        assert!(
            launch2.status_message.contains("Recovered"),
            "status line must announce recovery, got {:?}",
            launch2.status_message
        );
        let restored = launch2
            .workspace
            .open_docs
            .get("note.rs")
            .map(|d| String::from_utf8_lossy(&d.buffer.to_bytes()).into_owned());
        assert_eq!(
            restored.as_deref(),
            Some("// UNSAVED DRAFT\nfn main() {}\n"),
            "the unsaved draft must come back byte for byte"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    // The autosave tick journals a draft mid-session. Dropping launch 1 WITHOUT a clean quit
    // models a crash; launch 2 must still recover the draft. This proves the periodic write works
    // for "editor open, no chat", where the daemon stream loop never runs.
    #[test]
    fn desktop_periodic_autosave_survives_a_crash() {
        let base = temp_base("hotexit-crash");
        let state_dir = base.join("state");
        let work_dir = base.join("work");
        for d in [&state_dir, &work_dir] {
            if let Err(err) = std::fs::create_dir_all(d) {
                panic!("mkdir {}: {err}", d.display());
            }
        }
        if let Err(err) = std::fs::write(work_dir.join("note.rs"), b"fn main() {}\n") {
            panic!("seed note.rs: {err}");
        }

        let mut launch1 = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        if let Err(err) = launch1.workspace.open_file("note.rs") {
            panic!("open_file: {err}");
        }
        {
            let Some(doc) = launch1.workspace.active_doc.as_mut() else {
                panic!("note.rs did not become the active document");
            };
            if let Err(err) = doc.insert_text_at_cursor("// CRASH DRAFT\n", false) {
                panic!("edit: {err}");
            }
        }
        assert!(
            launch1.hotexit_autosave_tick(),
            "the first tick journals the draft"
        );
        drop(launch1);

        let launch2 = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        assert!(
            launch2.status_message.contains("Recovered"),
            "status line must announce recovery, got {:?}",
            launch2.status_message
        );
        let restored = launch2
            .workspace
            .open_docs
            .get("note.rs")
            .map(|d| String::from_utf8_lossy(&d.buffer.to_bytes()).into_owned());
        assert_eq!(restored.as_deref(), Some("// CRASH DRAFT\nfn main() {}\n"));
        let _ = std::fs::remove_dir_all(&base);
    }

    // A draft is journaled, then the file is saved (buffer clean). The next reconcile at quit
    // removes the entry, so launch 2 recovers nothing. On 97a3f2939 the journal kept the pre-save
    // draft and recovered older text marked unsaved.
    #[test]
    fn desktop_no_stale_draft_after_save_and_quit() {
        let base = temp_base("hotexit-stale");
        let state_dir = base.join("state");
        let work_dir = base.join("work");
        for d in [&state_dir, &work_dir] {
            if let Err(err) = std::fs::create_dir_all(d) {
                panic!("mkdir {}: {err}", d.display());
            }
        }
        if let Err(err) = std::fs::write(work_dir.join("note.rs"), b"fn main() {}\n") {
            panic!("seed note.rs: {err}");
        }

        let mut launch1 = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        if let Err(err) = launch1.workspace.open_file("note.rs") {
            panic!("open_file: {err}");
        }
        {
            let Some(doc) = launch1.workspace.active_doc.as_mut() else {
                panic!("note.rs did not become the active document");
            };
            if let Err(err) = doc.insert_text_at_cursor("// DRAFT\n", false) {
                panic!("edit: {err}");
            }
        }
        assert!(
            launch1.hotexit_autosave_tick(),
            "the tick journals the draft"
        );
        // The user saves: the buffer becomes clean.
        if let Some(doc) = launch1.workspace.active_doc.as_mut() {
            doc.dirty = false;
        }
        launch1.persist_hotexit_on_quit();
        drop(launch1);

        let launch2 = SharbhDesktopView::with_workspace_deferred(
            Some(state_dir.clone()),
            Some(work_dir.clone()),
            false,
            ThemeId::SharbhDark,
            false,
        );
        assert!(
            !launch2.status_message.contains("Recovered"),
            "no stale recovery expected, got {:?}",
            launch2.status_message
        );
        assert!(
            !launch2.workspace.open_docs.contains_key("note.rs"),
            "no stale draft may be restored"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // Fault 2: after a draft is journaled and the autosave loop goes idle, a save, an undo to the
    // clean state, or a close must re-arm the loop so the stale entry is reconciled away WITHOUT a
    // clean quit. Each case edits, ticks twice (the second is a no-op), performs the operation,
    // checks that the window would re-arm (hotexit_should_arm), ticks once to reconcile, then drops
    // the view like a crash. Launch 2 must recover nothing. On ff02660c3 arm looked only at
    // has_dirty, so after the operation the loop never restarted and a crash recovered stale text.
    #[test]
    fn desktop_no_stale_draft_after_save_undo_or_close_without_clean_quit() {
        for case in ["save", "undo", "close"] {
            let base = temp_base(&format!("hotexit-rearm-{case}"));
            let state_dir = base.join("state");
            let work_dir = base.join("work");
            for d in [&state_dir, &work_dir] {
                if let Err(err) = std::fs::create_dir_all(d) {
                    panic!("[{case}] mkdir {}: {err}", d.display());
                }
            }
            if let Err(err) = std::fs::write(work_dir.join("note.rs"), b"fn main() {}\n") {
                panic!("[{case}] seed note.rs: {err}");
            }

            let mut launch1 = SharbhDesktopView::with_workspace_deferred(
                Some(state_dir.clone()),
                Some(work_dir.clone()),
                false,
                ThemeId::SharbhDark,
                false,
            );
            if let Err(err) = launch1.workspace.open_file("note.rs") {
                panic!("[{case}] open_file: {err}");
            }
            {
                let Some(doc) = launch1.workspace.active_doc.as_mut() else {
                    panic!("[{case}] note.rs did not become active");
                };
                if let Err(err) = doc.insert_text_at_cursor("// DRAFT\n", false) {
                    panic!("[{case}] edit: {err}");
                }
            }
            assert!(
                launch1.hotexit_autosave_tick(),
                "[{case}] first tick journals"
            );
            assert!(
                !launch1.hotexit_autosave_tick(),
                "[{case}] second tick is a no-op; the loop would stop"
            );

            match case {
                // A save or an undo back to the clean state clears the dirty flag.
                "save" | "undo" => {
                    if let Some(doc) = launch1.workspace.active_doc.as_mut() {
                        doc.dirty = false;
                    }
                    launch1.workspace.sync_active_doc_into_map();
                }
                // Closing the active file removes it from the workbench.
                "close" => {
                    launch1.workspace.active_doc = None;
                    launch1.workspace.open_docs.remove("note.rs");
                }
                _ => unreachable!(),
            }

            assert!(
                launch1.hotexit_should_arm(),
                "[{case}] the window must re-arm to reconcile the stale entry"
            );
            let _ = launch1.hotexit_autosave_tick();
            // Crash: drop without the clean-quit hook.
            drop(launch1);

            let launch2 = SharbhDesktopView::with_workspace_deferred(
                Some(state_dir.clone()),
                Some(work_dir.clone()),
                false,
                ThemeId::SharbhDark,
                false,
            );
            assert!(
                !launch2.status_message.contains("Recovered"),
                "[{case}] no stale recovery expected, got {:?}",
                launch2.status_message
            );
            assert!(
                !launch2.workspace.open_docs.contains_key("note.rs"),
                "[{case}] no stale draft may be restored after a crash"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    // Fault 3: two desktop windows in ONE process. flock is per open-file-description, so the
    // in-process owner lock still conflicts. Window 1 journals a draft and stays alive; window 2
    // on the same project must not restore it and must not own the profile.
    #[test]
    fn desktop_second_window_does_not_adopt_live_drafts() {
        let (base, state, work) = dirs("hotexit-f3a");
        seed(work.join("note.rs"), b"fn main() {}\n");

        let mut win1 = launch(&state, &work);
        draft(&mut win1, "note.rs", "// W1\n");
        assert!(win1.hotexit_autosave_tick(), "window 1 journals its draft");
        assert!(win1.hotexit_is_owner(), "window 1 owns the profile");

        let win2 = launch(&state, &work);
        assert!(
            !win2.hotexit_is_owner(),
            "window 2 is not owner while window 1 lives"
        );
        assert!(
            !win2.status_message.contains("Recovered"),
            "window 2 shows no recovery, got {:?}",
            win2.status_message
        );
        assert!(
            !win2.workspace.open_docs.contains_key("note.rs"),
            "window 2 must not adopt window 1's live draft"
        );
        drop(win2);
        drop(win1);
        let _ = std::fs::remove_dir_all(&base);
    }

    // After the owner quits, a surviving non-owner takes the lock at its next tick, so a new window
    // still cannot restore the live drafts. A small gap (up to one ~2s tick) exists right after the
    // owner quits: a window opened in that gap can still restore.
    #[test]
    fn desktop_owner_lock_transfers_when_owner_quits() {
        let (base, state, work) = dirs("hotexit-f3b");
        seed(work.join("note.rs"), b"fn main() {}\n");

        let mut win1 = launch(&state, &work);
        draft(&mut win1, "note.rs", "// W1\n");
        assert!(win1.hotexit_autosave_tick());
        let mut win2 = launch(&state, &work);
        assert!(!win2.hotexit_is_owner());

        drop(win1); // owner quits, releasing the lock
        let _ = win2.hotexit_autosave_tick(); // win2 retries and becomes owner
        assert!(
            win2.hotexit_is_owner(),
            "the surviving window becomes owner after a tick"
        );

        let win3 = launch(&state, &work);
        assert!(
            !win3.hotexit_is_owner(),
            "a third window cannot own while window 2 lives"
        );
        assert!(
            !win3.status_message.contains("Recovered"),
            "window 3 shows no recovery"
        );
        drop(win3);
        drop(win2);
        let _ = std::fs::remove_dir_all(&base);
    }

    // Window 2 (non-owner) journals its own file and crashes. The owner must not delete window 2's
    // entry. After both are gone, a fresh owner recovers both drafts.
    #[test]
    fn desktop_non_owner_crash_keeps_its_entries() {
        let (base, state, work) = dirs("hotexit-f3c");
        seed(work.join("a.rs"), b"fn a() {}\n");
        seed(work.join("b.rs"), b"fn b() {}\n");

        let mut win1 = launch(&state, &work);
        draft(&mut win1, "a.rs", "// A1\n");
        assert!(win1.hotexit_autosave_tick());
        assert!(win1.hotexit_is_owner());

        let mut win2 = launch(&state, &work);
        assert!(!win2.hotexit_is_owner());
        draft(&mut win2, "b.rs", "// B1\n");
        assert!(
            win2.hotexit_autosave_tick(),
            "non-owner still journals its own draft"
        );
        drop(win2); // crash

        // The owner edits again and reconciles; it must keep b.rs.
        edit_active(&mut win1, "a.rs", "// A2\n");
        let _ = win1.hotexit_autosave_tick();
        win1.persist_hotexit_on_quit();
        drop(win1);

        let win3 = launch(&state, &work);
        assert!(win3.hotexit_is_owner());
        assert!(
            win3.status_message.contains("Recovered"),
            "got {:?}",
            win3.status_message
        );
        assert!(
            win3.workspace.open_docs.contains_key("a.rs"),
            "owner draft recovers"
        );
        assert!(
            win3.workspace.open_docs.contains_key("b.rs"),
            "crashed non-owner draft is kept and recovers"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // Stated limit: the same file edited in two windows is kept as the most recently WRITTEN draft
    // (by tick order), which may not be the most recently edited. A version always survives.
    #[test]
    fn desktop_same_file_in_two_windows_keeps_last_written() {
        let (base, state, work) = dirs("hotexit-f3d");
        seed(work.join("a.rs"), b"fn a() {}\n");

        let mut win1 = launch(&state, &work);
        draft(&mut win1, "a.rs", "// V1\n");
        assert!(win1.hotexit_autosave_tick());
        let mut win2 = launch(&state, &work);
        draft(&mut win2, "a.rs", "// V2\n");
        assert!(win2.hotexit_autosave_tick(), "non-owner writes a.rs last");

        drop(win2);
        drop(win1);
        let win3 = launch(&state, &work);
        let text = text_of(&win3, "a.rs");
        assert!(
            text.contains("// V2"),
            "the last-written draft (V2) is kept, got {text:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // A busy manifest lock refuses a tick write; the draft stays unsaved and the window keeps it.
    // A later edit plus tick, after the lock frees, still persists the newest content.
    #[test]
    fn desktop_edits_again_after_a_refused_write() {
        use srx_sys::FileLock as _;
        let (base, state, work) = dirs("hotexit-refused");
        seed(work.join("note.rs"), b"fn main() {}\n");

        let mut win = launch(&state, &work);
        draft(&mut win, "note.rs", "// E1\n");

        let Some(dir) = win.hotexit_journal_dir() else {
            panic!("journal dir must be set");
        };
        if let Err(err) = srx_sys::ensure_private_dir(&dir, "test dir") {
            panic!("ensure dir: {err}");
        }
        let blocker = srx_sys::AdvisoryFileLock::new();
        let lock_path = dir.join("manifest.lock");
        assert!(matches!(
            blocker.try_lock_exclusive(&lock_path.to_string_lossy()),
            Ok(true)
        ));

        // Refused write: nothing on disk, and the window keeps ticking (loop stays alive).
        assert!(
            win.hotexit_autosave_tick(),
            "a refused write keeps the loop alive"
        );
        assert!(
            !dir.join("manifest.bin").exists(),
            "nothing written while the lock is held"
        );

        // A second edit, then release and tick: the newest content persists.
        edit_active(&mut win, "note.rs", "// E2\n");
        let _ = blocker.unlock(&lock_path.to_string_lossy());
        assert!(
            win.hotexit_autosave_tick(),
            "write succeeds once the lock frees"
        );
        win.persist_hotexit_on_quit();
        drop(win);

        let win2 = launch(&state, &work);
        let text = text_of(&win2, "note.rs");
        assert!(
            text.contains("// E1") && text.contains("// E2"),
            "both edits persist after the refusal, got {text:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
