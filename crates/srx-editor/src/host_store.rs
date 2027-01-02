//! Durable host editor revisions, undo, and chunk reassembly.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use srx_proto::{
    EditorHostChunkReq, EditorHostCommitReq, EditorHostOpReq, EditorHostOpResp,
    HOST_REVISION_MISMATCH,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CHUNK_TIMEOUT: Duration = Duration::from_secs(5);
const PERSIST_MARKER: &str = "persist.ok";

/// One replace edit carried in `op_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReplaceOp {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

#[derive(Debug, Clone)]
struct HostDoc {
    path: String,
    host_rev: u64,
    text: String,
    undo: Vec<String>,
}

#[derive(Debug)]
struct ChunkBuf {
    started: Instant,
    host_rev: u64,
    chunk_count: u32,
    parts: BTreeMap<u32, Vec<u8>>,
}

/// Durable host editor store backed by `<state-dir>/editor/session.db`.
pub struct HostEditorStore {
    editor_dir: PathBuf,
    conn: Connection,
    docs: BTreeMap<String, HostDoc>,
    chunks: BTreeMap<(String, String), ChunkBuf>,
}

impl HostEditorStore {
    /// Opens or creates the durable editor store.
    pub fn open(state_dir: &Path) -> Result<Self, String> {
        let editor_dir = state_dir.join("editor");
        fs::create_dir_all(&editor_dir).map_err(|e| format!("create editor dir: {e}"))?;
        let db_path = editor_dir.join("session.db");
        let marker = editor_dir.join(PERSIST_MARKER);
        if marker.exists() && !db_path.exists() {
            return Err("session.db is missing after a prior persist".to_owned());
        }
        let created = !db_path.exists();
        let conn = Connection::open(&db_path).map_err(|e| format!("open session.db: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS docs (
                doc_id TEXT PRIMARY KEY,
                path TEXT NOT NULL,
                host_rev INTEGER NOT NULL,
                text TEXT NOT NULL,
                checksum TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revisions (
                doc_id TEXT NOT NULL,
                host_rev INTEGER NOT NULL,
                text TEXT NOT NULL,
                checksum TEXT NOT NULL,
                PRIMARY KEY (doc_id, host_rev)
            );
            CREATE TABLE IF NOT EXISTS undo (
                doc_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                text TEXT NOT NULL,
                PRIMARY KEY (doc_id, seq)
            );",
        )
        .map_err(|e| format!("init session.db: {e}"))?;
        let mut store = Self {
            editor_dir,
            conn,
            docs: BTreeMap::new(),
            chunks: BTreeMap::new(),
        };
        if created {
            store.persist_marker()?;
        } else {
            store.restore()?;
        }
        Ok(store)
    }

    fn persist_marker(&self) -> Result<(), String> {
        fs::write(self.editor_dir.join(PERSIST_MARKER), b"1")
            .map_err(|e| format!("write persist marker: {e}"))
    }

    fn checksum(text: &str) -> String {
        blake3::hash(text.as_bytes()).to_hex().to_string()
    }

    fn restore(&mut self) -> Result<(), String> {
        let mut stmt = self
            .conn
            .prepare("SELECT doc_id, path, host_rev, text, checksum FROM docs")
            .map_err(|e| format!("prepare restore: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| format!("query restore: {e}"))?;
        for row in rows {
            let (doc_id, path, host_rev, text, checksum) =
                row.map_err(|e| format!("read restore row: {e}"))?;
            if checksum != Self::checksum(&text) {
                return Err("restore checksum failed".to_owned());
            }
            let host_rev = u64::try_from(host_rev).map_err(|_| "invalid host_rev".to_owned())?;
            let undo = self.load_undo(&doc_id)?;
            self.docs.insert(
                doc_id,
                HostDoc {
                    path,
                    host_rev,
                    text,
                    undo,
                },
            );
        }
        Ok(())
    }

    fn load_undo(&self, doc_id: &str) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT text FROM undo WHERE doc_id = ?1 ORDER BY seq ASC")
            .map_err(|e| format!("prepare undo: {e}"))?;
        let rows = stmt
            .query_map(params![doc_id], |row| row.get::<_, String>(0))
            .map_err(|e| format!("query undo: {e}"))?;
        let mut undo = Vec::new();
        for row in rows {
            undo.push(row.map_err(|e| format!("read undo row: {e}"))?);
        }
        Ok(undo)
    }

    fn persist_doc(&self, doc_id: &str, doc: &HostDoc) -> Result<(), String> {
        let checksum = Self::checksum(&doc.text);
        self.conn
            .execute(
                "INSERT INTO docs (doc_id, path, host_rev, text, checksum)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(doc_id) DO UPDATE SET
                    path = excluded.path,
                    host_rev = excluded.host_rev,
                    text = excluded.text,
                    checksum = excluded.checksum",
                params![doc_id, doc.path, doc.host_rev as i64, doc.text, checksum],
            )
            .map_err(|e| format!("persist doc: {e}"))?;
        self.conn
            .execute(
                "INSERT INTO revisions (doc_id, host_rev, text, checksum)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(doc_id, host_rev) DO UPDATE SET
                    text = excluded.text,
                    checksum = excluded.checksum",
                params![doc_id, doc.host_rev as i64, doc.text, checksum],
            )
            .map_err(|e| format!("persist revision: {e}"))?;
        self.conn
            .execute("DELETE FROM undo WHERE doc_id = ?1", params![doc_id])
            .map_err(|e| format!("clear undo: {e}"))?;
        for (seq, text) in doc.undo.iter().enumerate() {
            self.conn
                .execute(
                    "INSERT INTO undo (doc_id, seq, text) VALUES (?1, ?2, ?3)",
                    params![doc_id, seq as i64, text],
                )
                .map_err(|e| format!("persist undo: {e}"))?;
        }
        self.persist_marker()
    }

    /// Loads a document into the host store. Empty first open starts at `host_rev` `0`.
    pub fn open_doc(
        &mut self,
        doc_id: &str,
        path: &str,
        text: String,
    ) -> Result<EditorHostOpResp, String> {
        if let Some(doc) = self.docs.get(doc_id) {
            return Ok(EditorHostOpResp {
                doc_id: doc_id.to_owned(),
                host_rev: doc.host_rev,
                result: doc.text.clone(),
            });
        }
        let doc = HostDoc {
            path: path.to_owned(),
            host_rev: 0,
            text,
            undo: Vec::new(),
        };
        self.persist_doc(doc_id, &doc)?;
        let resp = EditorHostOpResp {
            doc_id: doc_id.to_owned(),
            host_rev: 0,
            result: doc.text.clone(),
        };
        self.docs.insert(doc_id.to_owned(), doc);
        Ok(resp)
    }

    fn require_doc(&self, doc_id: &str, host_rev: u64) -> Result<&HostDoc, String> {
        let doc = self
            .docs
            .get(doc_id)
            .ok_or_else(|| format!("unknown doc_id {doc_id}"))?;
        if doc.host_rev != host_rev {
            return Err(HOST_REVISION_MISMATCH.to_owned());
        }
        Ok(doc)
    }

    fn apply_replace(text: &str, op: &HostReplaceOp) -> Result<String, String> {
        if op.start > op.end || op.end > text.len() {
            return Err("replace range is outside the buffer".to_owned());
        }
        if !text.is_char_boundary(op.start) || !text.is_char_boundary(op.end) {
            return Err("replace range is not a char boundary".to_owned());
        }
        let mut next = String::with_capacity(text.len() - (op.end - op.start) + op.text.len());
        next.push_str(&text[..op.start]);
        next.push_str(&op.text);
        next.push_str(&text[op.end..]);
        Ok(next)
    }

    /// Applies one durable replace when `host_rev` matches.
    pub fn apply(&mut self, req: &EditorHostOpReq) -> Result<EditorHostOpResp, String> {
        let current = self.require_doc(&req.doc_id, req.host_rev)?.clone();
        let op: HostReplaceOp = if req.op_bytes.is_empty() {
            return Err("apply op_bytes is empty".to_owned());
        } else {
            serde_json::from_slice(&req.op_bytes).map_err(|e| format!("apply op_bytes: {e}"))?
        };
        let next_text = Self::apply_replace(&current.text, &op)?;
        let mut next = current;
        next.undo.push(next.text.clone());
        next.text = next_text;
        next.host_rev = next.host_rev.saturating_add(1);
        self.persist_doc(&req.doc_id, &next)?;
        let resp = EditorHostOpResp {
            doc_id: req.doc_id.clone(),
            host_rev: next.host_rev,
            result: next.text.clone(),
        };
        self.docs.insert(req.doc_id.clone(), next);
        Ok(resp)
    }

    /// Restores the previous durable text when `host_rev` matches.
    pub fn undo(&mut self, req: &EditorHostOpReq) -> Result<EditorHostOpResp, String> {
        let current = self.require_doc(&req.doc_id, req.host_rev)?.clone();
        let mut next = current;
        let Some(prev) = next.undo.pop() else {
            return Err("no durable undo remains".to_owned());
        };
        next.text = prev;
        next.host_rev = next.host_rev.saturating_add(1);
        self.persist_doc(&req.doc_id, &next)?;
        let resp = EditorHostOpResp {
            doc_id: req.doc_id.clone(),
            host_rev: next.host_rev,
            result: next.text.clone(),
        };
        self.docs.insert(req.doc_id.clone(), next);
        Ok(resp)
    }

    /// Returns the current buffer text for review.
    pub fn review(&self, req: &EditorHostOpReq) -> Result<EditorHostOpResp, String> {
        let doc = self.require_doc(&req.doc_id, req.host_rev)?;
        Ok(EditorHostOpResp {
            doc_id: req.doc_id.clone(),
            host_rev: doc.host_rev,
            result: doc.text.clone(),
        })
    }

    /// Returns the current buffer and path for save.
    pub fn save_snapshot(
        &self,
        req: &EditorHostOpReq,
    ) -> Result<(String, EditorHostOpResp), String> {
        let doc = self.require_doc(&req.doc_id, req.host_rev)?;
        Ok((
            doc.path.clone(),
            EditorHostOpResp {
                doc_id: req.doc_id.clone(),
                host_rev: doc.host_rev,
                result: doc.text.clone(),
            },
        ))
    }

    /// Checks revision before commit and returns the buffer path.
    pub fn commit_ready(
        &self,
        req: &EditorHostCommitReq,
    ) -> Result<(String, EditorHostOpResp), String> {
        if req.message.trim().is_empty() {
            return Err("commit message is empty".to_owned());
        }
        let doc = self.require_doc(&req.doc_id, req.host_rev)?;
        Ok((
            doc.path.clone(),
            EditorHostOpResp {
                doc_id: req.doc_id.clone(),
                host_rev: doc.host_rev,
                result: req.message.clone(),
            },
        ))
    }

    /// Accepts one chunk and reassembles when every index is present.
    pub fn push_chunk(&mut self, req: &EditorHostChunkReq) -> Result<Option<Vec<u8>>, String> {
        if req.chunk_count == 0 || req.chunk_index >= req.chunk_count {
            return Err("chunk index is outside chunk_count".to_owned());
        }
        let key = (req.session_id.clone(), req.doc_id.clone());
        let now = Instant::now();
        let entry = self.chunks.entry(key.clone()).or_insert_with(|| ChunkBuf {
            started: now,
            host_rev: req.host_rev,
            chunk_count: req.chunk_count,
            parts: BTreeMap::new(),
        });
        if now.duration_since(entry.started) > CHUNK_TIMEOUT {
            self.chunks.remove(&key);
            return Err("chunk reassembly timed out".to_owned());
        }
        if entry.host_rev != req.host_rev || entry.chunk_count != req.chunk_count {
            self.chunks.remove(&key);
            return Err(HOST_REVISION_MISMATCH.to_owned());
        }
        entry.parts.insert(req.chunk_index, req.op_bytes.clone());
        if entry.parts.len() as u32 != req.chunk_count {
            return Ok(None);
        }
        let mut assembled = Vec::new();
        for idx in 0..req.chunk_count {
            let Some(part) = entry.parts.get(&idx) else {
                return Err("chunk reassembly is missing a part".to_owned());
            };
            assembled.extend_from_slice(part);
        }
        self.chunks.remove(&key);
        Ok(Some(assembled))
    }

    /// Returns the stored path for `doc_id`.
    pub fn doc_path(&self, doc_id: &str) -> Option<&str> {
        self.docs.get(doc_id).map(|d| d.path.as_str())
    }

    /// Returns the last durable revision for `doc_id`.
    pub fn host_rev(&self, doc_id: &str) -> Option<u64> {
        self.docs.get(doc_id).map(|d| d.host_rev)
    }
}

/// Reads a restored checksum for tests.
pub fn stored_checksum(state_dir: &Path, doc_id: &str) -> Result<Option<String>, String> {
    let db_path = state_dir.join("editor").join("session.db");
    if !db_path.exists() {
        return Ok(None);
    }
    let conn = Connection::open(&db_path).map_err(|e| format!("open session.db: {e}"))?;
    conn.query_row(
        "SELECT checksum FROM docs WHERE doc_id = ?1",
        params![doc_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|e| format!("read checksum: {e}"))
}
