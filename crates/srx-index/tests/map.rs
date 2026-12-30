use srx_index::OfflineEmbedder;
use srx_index::{SearchIndex, SqliteSearchIndex};
use srx_proto::TrustRank;
use std::sync::Arc;

fn run_map(
    bin: &str,
    ws: &std::path::Path,
    db: &std::path::Path,
    query: &str,
) -> srx_proto::MapRpcResponse {
    let out = std::process::Command::new(bin)
        .args([
            "map",
            "--workspace",
            &ws.to_string_lossy(),
            "--db",
            &db.to_string_lossy(),
            "--query",
            query,
            "--max-depth",
            "4",
            "--json",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run map {query}: {e}"));
    assert!(
        out.status.success(),
        "map {query} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("parse json: {e}"))
}

fn has(resp: &srx_proto::MapRpcResponse, path: &str) -> bool {
    resp.nodes.iter().any(|n| n.file_path == path)
}

// A renamed-away or deleted workspace file drops out of the map result.
#[test]
fn cli_map_skips_deleted_and_renamed_files() {
    let bin = env!("CARGO_BIN_EXE_srx-index");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("srx-map-skip-{nanos}"));
    let ws = root.join("ws");
    std::fs::create_dir_all(&ws).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    std::fs::write(ws.join("billing.rs"), "pub fn invoicetotalz() {}\n")
        .unwrap_or_else(|e| panic!("write billing.rs: {e}"));
    std::fs::write(ws.join("keep.rs"), "pub fn keepmez() {}\n")
        .unwrap_or_else(|e| panic!("write keep.rs: {e}"));
    let db = root.join("state/srx-index.db");

    let r1 = run_map(bin, &ws, &db, "invoicetotalz");
    assert!(has(&r1, "billing.rs"), "symbol must resolve before edits");

    std::fs::rename(ws.join("billing.rs"), ws.join("accounts.rs"))
        .unwrap_or_else(|e| panic!("rename: {e}"));
    let r2 = run_map(bin, &ws, &db, "invoicetotalz");
    assert!(
        has(&r2, "accounts.rs"),
        "renamed file must appear at its new path"
    );
    assert!(
        !has(&r2, "billing.rs"),
        "renamed-away path must be skipped, got {:?}",
        r2.nodes
    );

    std::fs::remove_file(ws.join("accounts.rs")).unwrap_or_else(|e| panic!("rm: {e}"));
    let r3 = run_map(bin, &ws, &db, "invoicetotalz");
    assert!(
        !has(&r3, "accounts.rs") && !has(&r3, "billing.rs"),
        "deleted file must be skipped, got {:?}",
        r3.nodes
    );

    let r4 = run_map(bin, &ws, &db, "keepmez");
    assert!(has(&r4, "keep.rs"), "live file must stay mapped");

    let _ = std::fs::remove_dir_all(&root);
}

// Mapping one workspace must not hide or delete notes or another project's rows
// that share the daemon's single srx-index.db.
#[tokio::test]
async fn cli_map_keeps_notes_and_other_projects_in_shared_db() {
    let bin = env!("CARGO_BIN_EXE_srx-index");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!("srx-map-shared-{nanos}"));
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap_or_else(|e| panic!("mkdir state: {e}"));
    let db = state.join("srx-index.db");
    let note_key = format!("vault:{}:pages/note.md", "ab".repeat(32));

    // Seed the shared database: a note chunk (namespaced key) and project A's file.
    {
        let idx = SqliteSearchIndex::open(&db, Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("open seed: {e}"));
        idx.index_blob(
            "project_a.rs",
            "alphaunique marker body",
            TrustRank::RepoUnverified,
            10,
        )
        .await
        .unwrap_or_else(|e| panic!("index project_a: {e}"));
        idx.index_blob(
            &note_key,
            "betaunique note mention body",
            TrustRank::RepoUnverified,
            10,
        )
        .await
        .unwrap_or_else(|e| panic!("index note: {e}"));
    }

    // Map a different project (B) against the same database.
    let ws_b = root.join("ws_b");
    std::fs::create_dir_all(&ws_b).unwrap_or_else(|e| panic!("mkdir ws_b: {e}"));
    std::fs::write(ws_b.join("local.rs"), "pub fn gammaunique() {}\n")
        .unwrap_or_else(|e| panic!("write local.rs: {e}"));

    // Project A's file is absent under B, so it is filtered from B's result ...
    let ra = run_map(bin, &ws_b, &db, "alphaunique");
    assert!(
        !has(&ra, "project_a.rs"),
        "another project's missing path must not appear in this workspace, got {:?}",
        ra.nodes
    );
    // ... but the note (namespaced key) still appears, as before.
    let rb = run_map(bin, &ws_b, &db, "betaunique");
    assert!(
        rb.nodes.iter().any(|n| n.file_path.starts_with("vault:")),
        "note must still appear in the map result, got {:?}",
        rb.nodes
    );

    // Crucially, nothing was deleted: both rows are still searchable in the database.
    {
        let idx = SqliteSearchIndex::open(&db, Arc::new(OfflineEmbedder::unavailable()))
            .unwrap_or_else(|e| panic!("reopen: {e}"));
        let note_hits = idx
            .search_rrf("betaunique", 8, 0.0)
            .await
            .unwrap_or_else(|e| panic!("search note: {e}"));
        assert!(
            note_hits.iter().any(|h| h.file_id == note_key),
            "note row must survive map of another workspace"
        );
        let a_hits = idx
            .search_rrf("alphaunique", 8, 0.0)
            .await
            .unwrap_or_else(|e| panic!("search a: {e}"));
        assert!(
            a_hits.iter().any(|h| h.file_id == "project_a.rs"),
            "another project's row must survive map of this workspace"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}
