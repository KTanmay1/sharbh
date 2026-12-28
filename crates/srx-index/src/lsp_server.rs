//! Minimal pure-Rust Sharbh-as-LSP-server over Content-Length JSON-RPC 2.0 (`ADR-0035`).

use crate::lsp_client::{decode_lsp_frame, encode_lsp_frame};
use crate::scip::{
    MAX_SCIP_FILE_BYTES, ScipDocument, ScipSymbolDef, ScipSymbolKind, extract_scip_document,
};
use crate::types::IndexError;
use serde_json::{Value, json};
use srx_proto::{PositionEncoding, is_bidi_override};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};

/// Maximum open documents retained in memory by [`SharbhLspServer`].
pub const MAX_LSP_SERVER_DOCS: usize = 256;

struct OpenLspDoc {
    text: String,
    scip: ScipDocument,
}

/// Stateful pure-Rust LSP `3.18` server exposing document symbols, hover, definition, and diagnostics.
#[derive(Default)]
pub struct SharbhLspServer {
    docs: BTreeMap<String, OpenLspDoc>,
    position_encoding: PositionEncoding,
    shutdown_requested: bool,
}

impl SharbhLspServer {
    /// Creates a new LSP server defaulting to UTF-16 position encoding.
    #[must_use]
    pub fn new() -> Self {
        Self {
            docs: BTreeMap::new(),
            position_encoding: PositionEncoding::Utf16,
            shutdown_requested: false,
        }
    }

    /// Serves Content-Length framed JSON-RPC 2.0 messages until `exit` or EOF.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), IndexError> {
        while let Some(msg) = decode_lsp_frame(reader)? {
            let Some(method) = msg.get("method").and_then(Value::as_str) else {
                continue;
            };
            let id = msg.get("id").cloned();
            let params = msg.get("params").unwrap_or(&Value::Null);
            match method {
                "initialize" => {
                    self.position_encoding = negotiate_encoding(params);
                    let result = json!({
                        "capabilities": {
                            "positionEncoding": self.position_encoding.as_lsp_str(),
                            "textDocumentSync": 1,
                            "documentSymbolProvider": true,
                            "hoverProvider": true,
                            "definitionProvider": true,
                            "diagnosticProvider": {
                                "interFileDependencies": false,
                                "workspaceDiagnostics": false
                            }
                        },
                        "serverInfo": {
                            "name": "sharbh-lsp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    });
                    if let Some(req_id) = id {
                        write_lsp_reply(writer, req_id, Ok(result))?;
                    }
                }
                "initialized" => {}
                "textDocument/didOpen" => {
                    if let Some(doc) = params.get("textDocument")
                        && let (Some(uri), Some(text)) = (
                            doc.get("uri").and_then(Value::as_str),
                            doc.get("text").and_then(Value::as_str),
                        )
                    {
                        self.upsert_doc(uri, text)?;
                    }
                }
                "textDocument/didChange" => {
                    if let Some(uri) = params
                        .get("textDocument")
                        .and_then(|d| d.get("uri"))
                        .and_then(Value::as_str)
                        && let Some(text) = params
                            .get("contentChanges")
                            .and_then(Value::as_array)
                            .and_then(|arr| arr.last())
                            .and_then(|c| c.get("text"))
                            .and_then(Value::as_str)
                    {
                        self.upsert_doc(uri, text)?;
                    }
                }
                "textDocument/didClose" => {
                    if let Some(uri) = params
                        .get("textDocument")
                        .and_then(|d| d.get("uri"))
                        .and_then(Value::as_str)
                    {
                        self.docs.remove(uri);
                    }
                }
                "textDocument/documentSymbol" => {
                    let uri = doc_uri(params).unwrap_or("");
                    let encoding = self.position_encoding;
                    let items: Vec<Value> = self
                        .docs
                        .get(uri)
                        .map(|doc| {
                            doc.scip
                                .symbols
                                .iter()
                                .map(|s| {
                                    let line0 = s.line.saturating_sub(1);
                                    let name = short_symbol_name(&s.symbol_id);
                                    let end_char: usize =
                                        name.chars().map(|ch| char_units(ch, encoding)).sum();
                                    json!({
                                        "name": name,
                                        "kind": lsp_symbol_kind(s.kind),
                                        "range": {
                                            "start": { "line": line0, "character": 0 },
                                            "end": { "line": line0, "character": end_char }
                                        },
                                        "selectionRange": {
                                            "start": { "line": line0, "character": 0 },
                                            "end": { "line": line0, "character": end_char }
                                        }
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(req_id) = id {
                        write_lsp_reply(writer, req_id, Ok(Value::Array(items)))?;
                    }
                }
                "textDocument/hover" => {
                    let result = match self.find_symbol_at(params) {
                        Some((_, sym)) => json!({
                            "contents": {
                                "kind": "markdown",
                                "value": format!("```text\n{}\n```", sym.signature)
                            }
                        }),
                        None => Value::Null,
                    };
                    if let Some(req_id) = id {
                        write_lsp_reply(writer, req_id, Ok(result))?;
                    }
                }
                "textDocument/definition" => {
                    let result = match self.find_symbol_at(params) {
                        Some((uri, sym)) => {
                            let line0 = sym.line.saturating_sub(1);
                            json!({
                                "uri": uri,
                                "range": {
                                    "start": { "line": line0, "character": 0 },
                                    "end": { "line": line0, "character": 0 }
                                }
                            })
                        }
                        None => Value::Null,
                    };
                    if let Some(req_id) = id {
                        write_lsp_reply(writer, req_id, Ok(result))?;
                    }
                }
                "textDocument/diagnostic" => {
                    let uri = doc_uri(params).unwrap_or("");
                    let encoding = self.position_encoding;
                    let mut items = Vec::new();
                    if let Some(doc) = self.docs.get(uri) {
                        for (line_idx, line) in doc.text.lines().enumerate() {
                            let mut start = 0usize;
                            for ch in line.chars() {
                                let end = start + char_units(ch, encoding);
                                if is_bidi_override(ch) {
                                    items.push(json!({
                                        "range": {
                                            "start": { "line": line_idx, "character": start },
                                            "end": { "line": line_idx, "character": end }
                                        },
                                        "severity": 1,
                                        "source": "sharbh-lsp",
                                        "message": format!("Trojan-Source BiDi override U+{:04X}", ch as u32)
                                    }));
                                }
                                start = end;
                            }
                        }
                    }
                    if let Some(req_id) = id {
                        write_lsp_reply(
                            writer,
                            req_id,
                            Ok(json!({
                                "kind": "full",
                                "items": items
                            })),
                        )?;
                    }
                }
                "shutdown" => {
                    self.shutdown_requested = true;
                    if let Some(req_id) = id {
                        write_lsp_reply(writer, req_id, Ok(Value::Null))?;
                    }
                }
                "exit" => break,
                _ => {
                    if let Some(req_id) = id {
                        write_lsp_reply(
                            writer,
                            req_id,
                            Err((-32601, format!("method not found: {method}"))),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    fn upsert_doc(&mut self, uri: &str, text: &str) -> Result<(), IndexError> {
        if !self.docs.contains_key(uri) && self.docs.len() >= MAX_LSP_SERVER_DOCS {
            return Err(IndexError::InvalidInput(format!(
                "LSP server open document cap ({MAX_LSP_SERVER_DOCS}) exceeded"
            )));
        }
        if (text.len() as u64) > MAX_SCIP_FILE_BYTES {
            return Err(IndexError::InvalidInput(
                "LSP document exceeds SCIP file byte limit".to_owned(),
            ));
        }
        let file_id = uri.strip_prefix("file://").unwrap_or(uri);
        let scip = extract_scip_document(file_id, text);
        self.docs.insert(
            uri.to_owned(),
            OpenLspDoc {
                text: text.to_owned(),
                scip,
            },
        );
        Ok(())
    }

    fn find_symbol_at(&self, params: &Value) -> Option<(String, &ScipSymbolDef)> {
        let uri = doc_uri(params)?;
        let line = usize::try_from(params.get("position")?.get("line")?.as_u64()?).ok()?;
        let character =
            usize::try_from(params.get("position")?.get("character")?.as_u64()?).ok()?;
        let doc = self.docs.get(uri)?;
        let line_text = doc.text.lines().nth(line)?;
        let byte_col = character_to_byte(line_text, character, self.position_encoding);
        let ident = extract_ident_at(line_text, byte_col)?;
        for (doc_uri, open) in &self.docs {
            if let Some(sym) = open
                .scip
                .symbols
                .iter()
                .find(|s| short_symbol_name(&s.symbol_id) == ident)
            {
                return Some((doc_uri.clone(), sym));
            }
        }
        None
    }
}

fn negotiate_encoding(params: &Value) -> PositionEncoding {
    let supports_utf8 = params
        .get("capabilities")
        .and_then(|c| c.get("general"))
        .and_then(|g| g.get("positionEncodings"))
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("utf-8")));
    if supports_utf8 {
        PositionEncoding::Utf8
    } else {
        PositionEncoding::Utf16
    }
}

/// Returns the number of LSP `character` units that `ch` occupies in `encoding`.
const fn char_units(ch: char, encoding: PositionEncoding) -> usize {
    match encoding {
        PositionEncoding::Utf8 => ch.len_utf8(),
        PositionEncoding::Utf16 => ch.len_utf16(),
        PositionEncoding::Utf32 => 1,
    }
}

/// Converts an LSP `character` offset to a byte index inside one line.
///
/// Clamps offsets past the line end, and moves offsets inside a character to its start.
fn character_to_byte(line: &str, character: usize, encoding: PositionEncoding) -> usize {
    let mut units = 0usize;
    for (byte, ch) in line.char_indices() {
        units += char_units(ch, encoding);
        if units > character {
            return byte;
        }
    }
    line.len()
}

fn doc_uri(params: &Value) -> Option<&str> {
    params
        .get("textDocument")
        .and_then(|d| d.get("uri"))
        .and_then(Value::as_str)
}

fn short_symbol_name(symbol_id: &str) -> &str {
    symbol_id
        .rsplit_once('#')
        .map_or(symbol_id, |(_, name)| name)
}

const fn lsp_symbol_kind(kind: ScipSymbolKind) -> u32 {
    match kind {
        ScipSymbolKind::Function => 12,
        ScipSymbolKind::Method => 6,
        ScipSymbolKind::Struct => 23,
        ScipSymbolKind::Trait => 11,
        ScipSymbolKind::Module => 2,
        ScipSymbolKind::Type => 26,
        ScipSymbolKind::Constant => 14,
    }
}

/// Extracts the ASCII identifier that contains the UTF-8 `byte_col` inside `line`.
///
/// Clamps positions past the line content to the final byte, which resolves end-of-line hovers.
fn extract_ident_at(line: &str, byte_col: usize) -> Option<String> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let idx = byte_col.min(bytes.len() - 1);
    if !is_ident(bytes[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < bytes.len() && is_ident(bytes[end + 1]) {
        end += 1;
    }
    Some(line[start..=end].to_owned())
}

fn write_lsp_reply<W: Write>(
    writer: &mut W,
    id: Value,
    outcome: Result<Value, (i32, String)>,
) -> Result<(), IndexError> {
    let payload = match outcome {
        Ok(result) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result
        }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    };
    let frame = encode_lsp_frame(&payload)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| IndexError::InvalidInput(format!("LSP reply write failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn lsp_server_handles_full_lifecycle_symbols_hover_def_and_bidi_diagnostics()
    -> Result<(), Box<dyn std::error::Error>> {
        let requests = vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "capabilities": { "general": { "positionEncodings": ["utf-8", "utf-16"] } } }
            }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///repo/main.rs",
                        "text": "fn greet() {}\nfn main() { greet(); }\n"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///repo/evil.rs",
                        "text": "let s = \"a\u{202E}b\";\n"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/documentSymbol",
                "params": { "textDocument": { "uri": "file:///repo/main.rs" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 13 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 13 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "textDocument/diagnostic",
                "params": { "textDocument": { "uri": "file:///repo/evil.rs" } }
            }),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "shutdown", "params": null }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ];

        let mut input = Vec::new();
        for req in &requests {
            input.extend_from_slice(&encode_lsp_frame(req)?);
        }
        let mut output = Vec::new();
        let mut server = SharbhLspServer::new();
        server.serve_stdio(&mut Cursor::new(input), &mut output)?;

        let mut out_cur = Cursor::new(output);
        let mut replies = Vec::new();
        while let Some(v) = decode_lsp_frame(&mut out_cur)? {
            replies.push(v);
        }
        assert_eq!(replies.len(), 6);
        assert_eq!(
            replies[0]["result"]["capabilities"]["positionEncoding"],
            "utf-8"
        );
        assert_eq!(
            replies[1]["result"].as_array().map(Vec::len).unwrap_or(0),
            2
        );
        let hover_text = replies[2]["result"]["contents"]["value"]
            .as_str()
            .unwrap_or("");
        assert!(hover_text.contains("greet"));
        assert_eq!(replies[3]["result"]["uri"], "file:///repo/main.rs");
        assert_eq!(replies[3]["result"]["range"]["start"]["line"], 0);
        assert_eq!(replies[4]["result"]["kind"], "full");
        assert_eq!(
            replies[4]["result"]["items"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(replies[5]["result"], Value::Null);
        assert!(server.shutdown_requested);
        Ok(())
    }

    fn run_session(requests: &[Value]) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        let mut input = Vec::new();
        for req in requests {
            input.extend_from_slice(&encode_lsp_frame(req)?);
        }
        let mut output = Vec::new();
        let mut server = SharbhLspServer::new();
        server.serve_stdio(&mut Cursor::new(input), &mut output)?;
        let mut out_cur = Cursor::new(output);
        let mut replies = Vec::new();
        while let Some(v) = decode_lsp_frame(&mut out_cur)? {
            replies.push(v);
        }
        Ok(replies)
    }

    fn init_request(encodings: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "capabilities": { "general": { "positionEncodings": encodings } } }
        })
    }

    fn did_open(uri: &str, text: &str) -> Value {
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": uri, "text": text } }
        })
    }

    #[test]
    fn hover_and_definition_resolve_non_ascii_columns_in_utf8()
    -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-8"])),
            did_open("file:///repo/main.rs", "fn xy() {}\n// \u{1F600} xy zw\n"),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 8 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 8 }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        assert_eq!(
            replies[0]["result"]["capabilities"]["positionEncoding"],
            "utf-8"
        );
        let hover = replies[1]["result"]["contents"]["value"]
            .as_str()
            .unwrap_or("");
        assert!(
            hover.contains("xy"),
            "utf-8 hover must resolve xy, got {hover:?}"
        );
        assert_eq!(replies[2]["result"]["uri"], "file:///repo/main.rs");
        assert_eq!(replies[2]["result"]["range"]["start"]["line"], 0);
        Ok(())
    }

    #[test]
    fn definition_resolves_single_char_ident_after_non_bmp_in_utf16()
    -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-16"])),
            did_open("file:///repo/main.rs", "fn g() {}\n\u{1F600}g;\n"),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 2 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 2 }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        assert_eq!(
            replies[0]["result"]["capabilities"]["positionEncoding"],
            "utf-16"
        );
        let hover = replies[1]["result"]["contents"]["value"]
            .as_str()
            .unwrap_or("");
        assert!(
            hover.contains('g'),
            "utf-16 hover must resolve g, got {hover:?}"
        );
        assert_eq!(replies[2]["result"]["uri"], "file:///repo/main.rs");
        assert_eq!(replies[2]["result"]["range"]["start"]["line"], 0);
        Ok(())
    }

    #[test]
    fn document_symbol_ranges_stay_consistent_with_non_ascii_lines()
    -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-8"])),
            did_open("file:///repo/main.rs", "// \u{1F600}\nfn main() {}\n"),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/documentSymbol",
                "params": { "textDocument": { "uri": "file:///repo/main.rs" } }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        let items = replies[1]["result"].as_array().cloned().unwrap_or_default();
        assert_eq!(items.len(), 1);
        let sym = &items[0];
        assert_eq!(sym["name"], "main");
        assert_eq!(sym["range"]["end"]["character"], 4);
        assert_eq!(sym["selectionRange"]["start"], sym["range"]["start"]);
        assert_eq!(sym["selectionRange"]["end"], sym["range"]["end"]);
        Ok(())
    }

    #[test]
    fn diagnostics_report_bidi_columns_in_utf8() -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-8"])),
            did_open("file:///repo/evil.rs", "\u{1F600}\u{202E}\n"),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/diagnostic",
                "params": { "textDocument": { "uri": "file:///repo/evil.rs" } }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        let items = replies[1]["result"]["items"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["range"]["start"]["character"], 4);
        assert_eq!(items[0]["range"]["end"]["character"], 7);
        Ok(())
    }

    #[test]
    fn diagnostics_report_bidi_columns_in_utf16() -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-16"])),
            did_open("file:///repo/evil.rs", "\u{1F600}\u{202E}\n"),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/diagnostic",
                "params": { "textDocument": { "uri": "file:///repo/evil.rs" } }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        let items = replies[1]["result"]["items"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["range"]["start"]["character"], 2);
        assert_eq!(items[0]["range"]["end"]["character"], 3);
        Ok(())
    }

    #[test]
    fn ascii_positions_remain_unchanged() -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-8"])),
            did_open(
                "file:///repo/main.rs",
                "fn greet() {}\nfn main() { greet(); }\n",
            ),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/documentSymbol",
                "params": { "textDocument": { "uri": "file:///repo/main.rs" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 13 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": { "uri": "file:///repo/main.rs" },
                    "position": { "line": 1, "character": 13 }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        let items = replies[1]["result"].as_array().cloned().unwrap_or_default();
        assert_eq!(items.len(), 2);
        let greet = items
            .iter()
            .find(|s| s["name"] == "greet")
            .cloned()
            .unwrap_or(Value::Null);
        let main = items
            .iter()
            .find(|s| s["name"] == "main")
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(greet["range"]["end"]["character"], 5);
        assert_eq!(main["range"]["end"]["character"], 4);
        let hover = replies[2]["result"]["contents"]["value"]
            .as_str()
            .unwrap_or("");
        assert!(
            hover.contains("greet"),
            "ascii hover must resolve greet, got {hover:?}"
        );
        assert_eq!(replies[3]["result"]["uri"], "file:///repo/main.rs");
        assert_eq!(replies[3]["result"]["range"]["start"]["line"], 0);
        Ok(())
    }

    #[test]
    fn character_to_byte_clamps_and_keeps_unusual_separators() {
        use PositionEncoding::{Utf8, Utf16, Utf32};
        let line = "a\u{1F600}b\u{2028}c";
        for (encoding, b, c) in [(Utf8, 5, 9), (Utf16, 3, 5), (Utf32, 2, 4)] {
            assert_eq!(&line[character_to_byte(line, b, encoding)..], "b\u{2028}c");
            assert_eq!(&line[character_to_byte(line, c, encoding)..], "c");
            assert_eq!(character_to_byte(line, 99, encoding), line.len());
        }
        // An offset inside a multi-unit character moves to the character start.
        assert_eq!(character_to_byte(line, 3, Utf8), 1);
        assert_eq!(character_to_byte(line, 2, Utf16), 1);
        assert_eq!(character_to_byte("", 4, Utf16), 0);
    }

    #[test]
    fn diagnostics_after_line_separator_keep_the_full_column()
    -> Result<(), Box<dyn std::error::Error>> {
        let replies = run_session(&[
            init_request(json!(["utf-16"])),
            did_open(
                "file:///repo/evil.rs",
                "ab\u{2028}\u{202E}\u{1F600}\u{202E}\n",
            ),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/diagnostic",
                "params": { "textDocument": { "uri": "file:///repo/evil.rs" } }
            }),
            json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
        ])?;
        let items = &replies[1]["result"]["items"];
        assert_eq!(items[0]["range"]["start"]["character"], 3);
        assert_eq!(items[0]["range"]["end"]["character"], 4);
        assert_eq!(items[1]["range"]["start"]["character"], 6);
        Ok(())
    }
}
