//! Host editor revision, persist, and restore fail-closed tests.

use srx_editor::host_store::{HostEditorStore, HostReplaceOp};
use srx_proto::{EditorHostOpReq, HOST_REVISION_MISMATCH};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_state(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-editor-rev-{tag}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

fn apply_req(doc_id: &str, host_rev: u64, start: usize, end: usize, text: &str) -> EditorHostOpReq {
    EditorHostOpReq {
        session_id: "s1".to_owned(),
        doc_id: doc_id.to_owned(),
        host_rev,
        op_bytes: serde_json::to_vec(&HostReplaceOp {
            start,
            end,
            text: text.to_owned(),
        })
        .unwrap_or_else(|e| panic!("op json: {e}")),
    }
}

#[test]
fn revision_mismatch_rejects_durable_apply() {
    let state = temp_state("mismatch");
    let mut store = HostEditorStore::open(&state).unwrap_or_else(|e| panic!("open: {e}"));
    store
        .open_doc("src/lib.rs", "src/lib.rs", "hello".to_owned())
        .unwrap_or_else(|e| panic!("open doc: {e}"));
    let err = match store.apply(&apply_req("src/lib.rs", 9, 0, 5, "world")) {
        Ok(_) => panic!("mismatch must fail closed"),
        Err(err) => err,
    };
    assert_eq!(err, HOST_REVISION_MISMATCH);
}

#[test]
fn persist_and_restore_keep_last_host_rev() {
    let state = temp_state("restore");
    {
        let mut store = HostEditorStore::open(&state).unwrap_or_else(|e| panic!("open: {e}"));
        store
            .open_doc("src/lib.rs", "src/lib.rs", "hello".to_owned())
            .unwrap_or_else(|e| panic!("open doc: {e}"));
        let resp = store
            .apply(&apply_req("src/lib.rs", 0, 0, 5, "world"))
            .unwrap_or_else(|e| panic!("apply: {e}"));
        assert_eq!(resp.host_rev, 1);
        assert_eq!(resp.result, "world");
    }
    let store = HostEditorStore::open(&state).unwrap_or_else(|e| panic!("reopen: {e}"));
    assert_eq!(store.host_rev("src/lib.rs"), Some(1));
}

#[test]
fn missing_session_db_after_persist_fails_closed() {
    let state = temp_state("missing");
    {
        let mut store = HostEditorStore::open(&state).unwrap_or_else(|e| panic!("open: {e}"));
        store
            .open_doc("src/lib.rs", "src/lib.rs", "hello".to_owned())
            .unwrap_or_else(|e| panic!("open doc: {e}"));
    }
    fs::remove_file(state.join("editor").join("session.db"))
        .unwrap_or_else(|e| panic!("remove db: {e}"));
    let err = match HostEditorStore::open(&state) {
        Ok(_) => panic!("missing db must fail closed"),
        Err(err) => err,
    };
    assert!(err.contains("session.db is missing after a prior persist"));
}

#[test]
fn restore_checksum_mismatch_fails_closed() {
    let state = temp_state("checksum");
    {
        let mut store = HostEditorStore::open(&state).unwrap_or_else(|e| panic!("open: {e}"));
        store
            .open_doc("src/lib.rs", "src/lib.rs", "hello".to_owned())
            .unwrap_or_else(|e| panic!("open doc: {e}"));
    }
    let db = rusqlite::Connection::open(state.join("editor").join("session.db"))
        .unwrap_or_else(|e| panic!("db: {e}"));
    db.execute(
        "UPDATE docs SET checksum = 'deadbeef' WHERE doc_id = 'src/lib.rs'",
        [],
    )
    .unwrap_or_else(|e| panic!("tamper: {e}"));
    drop(db);
    let err = match HostEditorStore::open(&state) {
        Ok(_) => panic!("bad checksum must fail closed"),
        Err(err) => err,
    };
    assert!(err.contains("restore checksum failed"));
}
