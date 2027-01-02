//! Sandboxed per-language LSP session manager hosted inside `srx-index serve` (`ADR-0035`).

use crate::client::{
    LspClient, LspDiagnosticSeverity, LspDocumentSymbol, LspPosition, LspRange, LspServerSpec,
    SandboxedLspTransport,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    CMD_LSP_CODE_ACTIONS, CMD_LSP_COMPLETION, CMD_LSP_DEFINITION, CMD_LSP_DIAGNOSTICS,
    CMD_LSP_DID_CHANGE, CMD_LSP_DID_OPEN, CMD_LSP_DOC_SYMBOLS, CMD_LSP_FORMAT, CMD_LSP_HOVER,
    CMD_LSP_INLAY_HINTS, CMD_LSP_REFERENCES, CMD_LSP_RENAME, CMD_LSP_SIGNATURE_HELP, CMD_LSP_START,
    CMD_LSP_STOP, LspAckResp, LspCodeActionDto, LspCodeActionsReq, LspCodeActionsResp,
    LspCompletionDto, LspCompletionReq, LspCompletionResp, LspDefinitionReq, LspDefinitionResp,
    LspDiagnosticDto, LspDiagnosticsReq, LspDiagnosticsResp, LspDidChangeReq, LspDidOpenReq,
    LspDocSymbolsReq, LspDocSymbolsResp, LspFileEditsDto, LspFormatReq, LspFormatResp, LspHoverReq,
    LspHoverResp, LspInlayHintDto, LspInlayHintsReq, LspInlayHintsResp, LspLocationDto, LspPosDto,
    LspRangeDto, LspReferencesReq, LspReferencesResp, LspRenameReq, LspRenameResp,
    LspSignatureHelpReq, LspSignatureHelpResp, LspSignatureInfoDto, LspStartReq, LspStartResp,
    LspStopReq, LspSymbolDto, LspTextEditDto, SandboxTier, is_invisible_or_control,
};
use srx_sandbox::LocalSandboxProvider;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Maximum concurrent sandboxed LSP server processes managed by one `srx-index serve` worker.
pub const MAX_ACTIVE_LSP_SESSIONS: usize = 1;
const MAX_LSP_COMPLETION_ITEMS: usize = 128;
#[allow(dead_code)]
const MAX_LSP_SYMBOL_ITEMS: usize = 512;

/// Manages bounded sandboxed [`LspClient`] sessions keyed by `language_id`.
#[allow(dead_code)]
pub struct LspSessionManager {
    sessions: BTreeMap<String, LspClient<SandboxedLspTransport>>,
    order: VecDeque<String>,
    matcher: LinearSecretMatcher,
}

impl Default for LspSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LspSessionManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

impl LspSessionManager {
    /// Creates an empty dormant manager with zero spawned language servers.
    pub fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            order: VecDeque::new(),
            matcher: LinearSecretMatcher::new(),
        }
    }

    /// Returns `true` if `kind` belongs to `CMD_LSP_START..=CMD_LSP_INLAY_HINTS`.
    pub fn is_lsp_opcode(kind: u16) -> bool {
        (CMD_LSP_START..=CMD_LSP_INLAY_HINTS).contains(&kind)
    }

    /// Shuts down and drops every active sandboxed LSP server.
    pub fn shutdown_all(&mut self) {
        let keys: Vec<String> = self.sessions.keys().cloned().collect();
        for key in keys {
            if let Some(mut client) = self.sessions.remove(&key) {
                let _ = client.shutdown();
            }
        }
        self.order.clear();
    }

    /// Dispatches one framed `CMD_LSP_*` request from `srxd`.
    pub fn handle_lsp_rpc(&mut self, kind: u16, body: &[u8]) -> Result<Vec<u8>, (String, String)> {
        match kind {
            CMD_LSP_START => {
                let req: LspStartReq = decode_json(body)?;
                encode_json(&self.start(req)?)
            }
            CMD_LSP_DID_OPEN => {
                let req: LspDidOpenReq = decode_json(body)?;
                encode_json(&self.did_open(req)?)
            }
            CMD_LSP_DID_CHANGE => {
                let req: LspDidChangeReq = decode_json(body)?;
                encode_json(&self.did_change(req)?)
            }
            CMD_LSP_HOVER
            | CMD_LSP_DEFINITION
            | CMD_LSP_CODE_ACTIONS
            | CMD_LSP_DOC_SYMBOLS
            | CMD_LSP_FORMAT
            | CMD_LSP_REFERENCES
            | CMD_LSP_RENAME
            | CMD_LSP_SIGNATURE_HELP
            | CMD_LSP_INLAY_HINTS => Err((
                "later_layer".to_owned(),
                "LSP opcode waits for a later layer".to_owned(),
            )),
            CMD_LSP_COMPLETION => {
                let req: LspCompletionReq = decode_json(body)?;
                encode_json(&self.completion(req)?)
            }
            CMD_LSP_DIAGNOSTICS => {
                let req: LspDiagnosticsReq = decode_json(body)?;
                encode_json(&self.diagnostics(req)?)
            }
            CMD_LSP_STOP => {
                let req: LspStopReq = decode_json(body)?;
                encode_json(&self.stop(req)?)
            }
            _ => Err((
                "unsupported".to_owned(),
                format!("unsupported LSP opcode {kind:#06x}"),
            )),
        }
    }

    fn scrub(&self, text: &str) -> String {
        let (redacted, _) = self.matcher.redact(text);
        redacted
    }

    fn require_client(
        &mut self,
        language_id: &str,
    ) -> Result<&mut LspClient<SandboxedLspTransport>, (String, String)> {
        self.sessions.get_mut(language_id).ok_or_else(|| {
            (
                "lsp_not_running".to_owned(),
                format!("no active LSP session for language '{language_id}'"),
            )
        })
    }

    fn start(&mut self, req: LspStartReq) -> Result<LspStartResp, (String, String)> {
        crate::path::refuse_caller_command(&req.command, &req.args)
            .map_err(|e| ("caller_path".to_owned(), e))?;
        validate_clean_no_traversal("workspace_root", &req.workspace_root)?;
        if req.language_id.trim().is_empty() || req.language_id.chars().any(is_invisible_or_control)
        {
            return Err((
                "invalid_input".to_owned(),
                "language_id must be non-empty without control or BiDi characters".to_owned(),
            ));
        }

        let ws_path = PathBuf::from(&req.workspace_root);
        let ws_meta = std::fs::symlink_metadata(&ws_path).map_err(|e| {
            (
                "invalid_workspace".to_owned(),
                format!("workspace_root unreadable: {e}"),
            )
        })?;
        if ws_meta.file_type().is_symlink() || !ws_meta.file_type().is_dir() {
            return Err((
                "invalid_workspace".to_owned(),
                "workspace_root must be a non-symlink directory".to_owned(),
            ));
        }
        let canon_ws = std::fs::canonicalize(&ws_path).map_err(|e| {
            (
                "invalid_workspace".to_owned(),
                format!("canonicalize workspace_root failed: {e}"),
            )
        })?;

        let resolved_cmd = crate::path::discover_path_server(&req.language_id)
            .map_err(|e| ("lsp_not_found".to_owned(), e))?;
        let resolved_cmd = resolved_cmd.to_string_lossy().into_owned();
        let mut env_allowlist = BTreeMap::new();
        for (k, v) in std::env::vars() {
            if matches!(k.as_str(), "PATH" | "LANG" | "LC_ALL" | "TMPDIR" | "TERM") {
                env_allowlist.insert(k, v);
            }
        }
        let spec = LspServerSpec {
            language_id: req.language_id.clone(),
            command: resolved_cmd,
            args: crate::language::language_by_id(&req.language_id)
                .map(|lang| lang.lsp_args.iter().map(|s| (*s).to_owned()).collect())
                .unwrap_or_default(),
            workspace_root: canon_ws.clone(),
            env_allowlist,
        };
        spec.validate()
            .map_err(|e| ("invalid_spec".to_owned(), e.to_string()))?;

        // Replace any existing session for the same language, or evict oldest when at cap.
        if let Some(mut old) = self.sessions.remove(&req.language_id) {
            let _ = old.shutdown();
            self.order.retain(|id| id != &req.language_id);
        }
        while self.sessions.len() >= MAX_ACTIVE_LSP_SESSIONS {
            if let Some(oldest) = self.order.pop_front()
                && let Some(mut old) = self.sessions.remove(&oldest)
            {
                let _ = old.shutdown();
            } else {
                break;
            }
        }

        let provider = Arc::new(LocalSandboxProvider::new(false));
        let tx = SandboxedLspTransport::spawn(&spec, provider, SandboxTier::Tier2OsSandbox)
            .map_err(|e| ("lsp_spawn_failed".to_owned(), e.to_string()))?;
        let mut client = LspClient::new(tx);
        let root_uri = format!("file://{}", canon_ws.display());
        let caps = client
            .initialize(&root_uri)
            .map_err(|e| ("lsp_init_failed".to_owned(), e.to_string()))?;

        self.order.push_back(req.language_id.clone());
        self.sessions.insert(req.language_id.clone(), client);

        Ok(LspStartResp {
            language_id: req.language_id,
            hover: caps.hover,
            definition: caps.definition,
            completion: caps.completion,
            formatting: caps.formatting,
            pull_diagnostics: caps.pull_diagnostics,
        })
    }

    fn did_open(&mut self, req: LspDidOpenReq) -> Result<LspAckResp, (String, String)> {
        let client = self.require_client(&req.language_id)?;
        client
            .did_open(&req.uri, &req.language_id, req.version, &req.text)
            .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?;
        Ok(LspAckResp { ok: true })
    }

    fn did_change(&mut self, req: LspDidChangeReq) -> Result<LspAckResp, (String, String)> {
        let client = self.require_client(&req.language_id)?;
        client
            .did_change_full(&req.uri, req.version, &req.text)
            .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?;
        Ok(LspAckResp { ok: true })
    }

    #[allow(dead_code)]
    fn hover(&mut self, req: LspHoverReq) -> Result<LspHoverResp, (String, String)> {
        let raw = {
            let client = self.require_client(&req.language_id)?;
            client
                .hover(&req.uri, to_pos(req.pos))
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(match raw {
            Some(h) => LspHoverResp {
                contents_markdown: Some(self.scrub(&h.contents_markdown)),
                range: h.range.map(from_range),
            },
            None => LspHoverResp {
                contents_markdown: None,
                range: None,
            },
        })
    }

    #[allow(dead_code)]
    fn definition(&mut self, req: LspDefinitionReq) -> Result<LspDefinitionResp, (String, String)> {
        let locs = {
            let client = self.require_client(&req.language_id)?;
            client
                .goto_definition(&req.uri, to_pos(req.pos))
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspDefinitionResp {
            locations: locs
                .into_iter()
                .map(|l| LspLocationDto {
                    uri: l.uri,
                    range: from_range(l.range),
                })
                .collect(),
        })
    }

    fn completion(&mut self, req: LspCompletionReq) -> Result<LspCompletionResp, (String, String)> {
        let items = {
            let client = self.require_client(&req.language_id)?;
            client
                .completion(&req.uri, to_pos(req.pos))
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspCompletionResp {
            items: items
                .into_iter()
                .take(MAX_LSP_COMPLETION_ITEMS)
                .map(|item| {
                    let insert_text = item.insert_text.unwrap_or_else(|| item.label.clone());
                    LspCompletionDto {
                        label: self.scrub(&item.label),
                        insert_text: self.scrub(&insert_text),
                        detail: item.detail.map(|d| self.scrub(&d)),
                    }
                })
                .collect(),
        })
    }

    fn diagnostics(
        &mut self,
        req: LspDiagnosticsReq,
    ) -> Result<LspDiagnosticsResp, (String, String)> {
        let (result_id, diags) = {
            let client = self.require_client(&req.language_id)?;
            client
                .pull_diagnostics(&req.uri, req.previous_result_id.as_deref())
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspDiagnosticsResp {
            result_id,
            diagnostics: diags
                .into_iter()
                .map(|d| LspDiagnosticDto {
                    range: from_range(d.range),
                    severity: match d.severity {
                        LspDiagnosticSeverity::Error => 1,
                        LspDiagnosticSeverity::Warning => 2,
                        LspDiagnosticSeverity::Information => 3,
                        LspDiagnosticSeverity::Hint => 4,
                    },
                    code: d.code.map(|c| self.scrub(&c)),
                    message: self.scrub(&d.message),
                })
                .collect(),
        })
    }

    #[allow(dead_code)]
    fn code_actions(
        &mut self,
        req: LspCodeActionsReq,
    ) -> Result<LspCodeActionsResp, (String, String)> {
        let actions = {
            let client = self.require_client(&req.language_id)?;
            let cached = client.diagnostics_for(&req.uri).to_vec();
            client
                .code_actions(&req.uri, to_range(req.range), &cached)
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspCodeActionsResp {
            actions: actions
                .into_iter()
                .map(|a| {
                    let edits = a
                        .edit
                        .map(|we| {
                            we.changes
                                .into_iter()
                                .map(|(uri, file_edits)| LspFileEditsDto {
                                    uri,
                                    edits: file_edits
                                        .into_iter()
                                        .map(|e| LspTextEditDto {
                                            range: from_range(e.range),
                                            new_text: e.new_text,
                                        })
                                        .collect(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    LspCodeActionDto {
                        title: self.scrub(&a.title),
                        kind: a.kind.map(|k| self.scrub(&k)),
                        is_preferred: a.is_preferred,
                        edits,
                    }
                })
                .collect(),
        })
    }

    #[allow(dead_code)]
    fn doc_symbols(
        &mut self,
        req: LspDocSymbolsReq,
    ) -> Result<LspDocSymbolsResp, (String, String)> {
        let raw = {
            let client = self.require_client(&req.language_id)?;
            client
                .document_symbols(&req.uri)
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        let mut flat = Vec::new();
        flatten_symbols(&raw, &self.matcher, &mut flat);
        Ok(LspDocSymbolsResp { symbols: flat })
    }

    #[allow(dead_code)]
    fn format(&mut self, req: LspFormatReq) -> Result<LspFormatResp, (String, String)> {
        let edits = {
            let client = self.require_client(&req.language_id)?;
            client
                .formatting(&req.uri, req.tab_size.clamp(1, 16), req.insert_spaces)
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspFormatResp {
            edits: edits
                .into_iter()
                .map(|e| LspTextEditDto {
                    range: from_range(e.range),
                    new_text: e.new_text,
                })
                .collect(),
        })
    }

    fn stop(&mut self, req: LspStopReq) -> Result<LspAckResp, (String, String)> {
        if let Some(mut client) = self.sessions.remove(&req.language_id) {
            let _ = client.shutdown();
        }
        self.order.retain(|id| id != &req.language_id);
        Ok(LspAckResp { ok: true })
    }

    #[allow(dead_code)]
    fn references(&mut self, req: LspReferencesReq) -> Result<LspReferencesResp, (String, String)> {
        let locs = {
            let client = self.require_client(&req.language_id)?;
            client
                .references(&req.uri, to_pos(req.pos), req.include_declaration)
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspReferencesResp {
            locations: locs
                .into_iter()
                .take(MAX_LSP_SYMBOL_ITEMS)
                .map(|l| LspLocationDto {
                    uri: l.uri,
                    range: from_range(l.range),
                })
                .collect(),
        })
    }

    #[allow(dead_code)]
    fn rename(&mut self, req: LspRenameReq) -> Result<LspRenameResp, (String, String)> {
        validate_clean_no_traversal("new_name", &req.new_name)?;
        let edit = {
            let client = self.require_client(&req.language_id)?;
            client
                .rename(&req.uri, to_pos(req.pos), &req.new_name)
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        let files = edit
            .map(|we| {
                we.changes
                    .into_iter()
                    .map(|(uri, edits)| LspFileEditsDto {
                        uri,
                        edits: edits
                            .into_iter()
                            .map(|e| LspTextEditDto {
                                range: from_range(e.range),
                                new_text: e.new_text,
                            })
                            .collect(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(LspRenameResp { files })
    }

    #[allow(dead_code)]
    fn signature_help(
        &mut self,
        req: LspSignatureHelpReq,
    ) -> Result<LspSignatureHelpResp, (String, String)> {
        let raw = {
            let client = self.require_client(&req.language_id)?;
            client
                .signature_help(&req.uri, to_pos(req.pos))
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(match raw {
            Some(sh) => LspSignatureHelpResp {
                signatures: sh
                    .signatures
                    .into_iter()
                    .map(|s| LspSignatureInfoDto {
                        label: self.scrub(&s.label),
                        documentation: s.documentation.map(|d| self.scrub(&d)),
                        parameters: s.parameters.into_iter().map(|p| self.scrub(&p)).collect(),
                    })
                    .collect(),
                active_signature: sh.active_signature,
                active_parameter: sh.active_parameter,
            },
            None => LspSignatureHelpResp {
                signatures: Vec::new(),
                active_signature: None,
                active_parameter: None,
            },
        })
    }

    #[allow(dead_code)]
    fn inlay_hints(
        &mut self,
        req: LspInlayHintsReq,
    ) -> Result<LspInlayHintsResp, (String, String)> {
        let raw = {
            let client = self.require_client(&req.language_id)?;
            client
                .inlay_hints(&req.uri, to_range(req.range))
                .map_err(|e| ("lsp_error".to_owned(), e.to_string()))?
        };
        Ok(LspInlayHintsResp {
            hints: raw
                .into_iter()
                .take(MAX_LSP_SYMBOL_ITEMS)
                .map(|h| LspInlayHintDto {
                    position: from_pos(h.position),
                    label: self.scrub(&h.label),
                    kind: h.kind,
                })
                .collect(),
        })
    }
}

#[allow(dead_code)]
fn flatten_symbols(
    nodes: &[LspDocumentSymbol],
    matcher: &LinearSecretMatcher,
    out: &mut Vec<LspSymbolDto>,
) {
    for node in nodes {
        if out.len() >= MAX_LSP_SYMBOL_ITEMS {
            return;
        }
        let (name, _) = matcher.redact(&node.name);
        out.push(LspSymbolDto {
            name,
            kind: symbol_kind_label(node.kind).to_owned(),
            line: node.selection_range.start.line,
        });
        flatten_symbols(&node.children, matcher, out);
    }
}

#[allow(dead_code)]
fn symbol_kind_label(kind: u32) -> &'static str {
    match kind {
        2 => "module",
        3 => "namespace",
        5 => "class",
        6 => "method",
        10 => "enum",
        11 => "interface",
        12 => "function",
        13 => "variable",
        14 => "constant",
        23 => "struct",
        _ => "symbol",
    }
}

fn to_pos(p: LspPosDto) -> LspPosition {
    LspPosition {
        line: p.line,
        character: p.character,
    }
}

fn from_pos(p: LspPosition) -> LspPosDto {
    LspPosDto {
        line: p.line,
        character: p.character,
    }
}

#[allow(dead_code)]
fn to_range(r: LspRangeDto) -> LspRange {
    LspRange {
        start: to_pos(r.start),
        end: to_pos(r.end),
    }
}

fn from_range(r: LspRange) -> LspRangeDto {
    LspRangeDto {
        start: from_pos(r.start),
        end: from_pos(r.end),
    }
}

fn validate_clean_no_traversal(field: &str, value: &str) -> Result<(), (String, String)> {
    if value.trim().is_empty() || value.chars().any(is_invisible_or_control) {
        return Err((
            "invalid_input".to_owned(),
            format!("{field} must be non-empty without control or BiDi characters"),
        ));
    }
    if Path::new(value)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err((
            "invalid_input".to_owned(),
            format!("{field} must not contain parent traversal"),
        ));
    }
    Ok(())
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, (String, String)> {
    serde_json::from_slice(bytes).map_err(|e| ("bad_request".to_owned(), e.to_string()))
}

fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, (String, String)> {
    serde_json::to_vec(value).map_err(|e| ("encode_error".to_owned(), e.to_string()))
}
