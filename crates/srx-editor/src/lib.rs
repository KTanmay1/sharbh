//! Provides a headless rope editor core in pure Rust for Sharbh. Includes typed `ADR-0004`
//! coordinates, a modal engine, line and word diff, `HashAnchoredAnnotation`, incremental
//! `TokenStore`, and search.
//!
//! Contains no GPU, window, network, `wasmtime`, or `onig` dependencies.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

pub mod buffer;
pub mod diff;
pub mod editing;
pub mod folding;
pub mod formatter;
#[cfg(not(target_arch = "wasm32"))]
pub mod fs_source;
pub mod height;
pub mod history;
pub mod hooks;
#[cfg(feature = "worker")]
pub mod host_store;
pub mod ide;
pub mod json_edit;
pub mod macros;
pub mod markdown;
pub mod math;
pub mod modal;
pub mod modeline;
pub mod multibuffer;
pub mod notebook;
pub mod offsets;
pub mod outliner;
pub mod paged;
pub mod search;
pub mod session;
#[cfg(all(feature = "grammars", not(target_arch = "wasm32")))]
pub mod syntax;
pub mod tabular;
pub mod test_explorer;
pub mod tokens;
pub mod undo_tree;

pub use buffer::{
    BufferEncoding, BufferError, CaseTransform, CopyCutPayload, CursorSelection,
    DEFAULT_MULTI_CURSOR_LIMIT, FileTurnCheckpoint, HostSyncState, ImePreedit, IndentationStyle,
    LineEnding, LinePermuteOp, LspTextEdit, MAX_INVERTED_BOOKMARKS, MAX_MULTI_CURSOR_LIMIT,
    MultiCursorState, RopeBuffer, TextBuffer, TextCodecOp, TextEdit, TextStats, apply_text_codec,
    block_comment_delimiters_for_path, build_convert_indentation_edits,
    build_delete_bookmarked_lines_edits, build_delete_unbookmarked_lines_edits,
    build_ensure_final_newline_edit, build_extract_bookmarked_lines_text,
    build_trim_leading_whitespace_edits, build_trim_trailing_whitespace_edits,
    comment_prefix_for_path, detect_indentation, eval_arithmetic_expr, find_companion_file,
    invert_bookmarks_in_buffer, permute_lines_edits, reanchor_bookmarks_on_all_lines,
    reindent_edits, unwrap_paragraph_edits, wrap_paragraph_edits,
};
pub use diff::{
    AnnotationAnchorStatus, DEFAULT_WORD_DIFF_MAX_CELLS, DEFAULT_WORD_DIFF_MAX_LINE_BYTES,
    DiffHunk, DiffLine, DiffOp, DiffReport, HashAnchoredAnnotation, MergeRegion, MergeResolution,
    MovedLineBlock, ThreeWayMergeDoc, WordDiffSegment, compute_buffer_diff,
    compute_line_blake3_prefix, compute_line_diff, compute_three_way_merge, compute_word_diff,
    compute_word_diff_bounded, reanchor_annotation,
};
pub use editing::{
    BRACKET_PALETTE_DEPTH, BracketKind, BracketPairMatch, BracketSpan, BufferFindMatch,
    BufferFindOptions, ExpandedSnippet, FindError, FoldKind, FoldRange, FoldState,
    MAX_BRACKET_SCAN_BYTES, MAX_BUFFER_FIND_MATCHES, MAX_REPLACE_EXPANDED_COMPACT_BYTES,
    MAX_REPLACE_EXPANDED_DESKTOP_BYTES, MAX_STICKY_HEADERS, MinimapRow, REGEX_WINDOW_OVERLAP_BYTES,
    SnippetContext, SnippetSession, SnippetTabstop, StickyHeader, SuspiciousCharKind,
    SuspiciousCharSpan, VisualLineSegment, WrapMode, build_regex_replace_edits,
    build_replace_edits, compile_safe_regex, compute_bracket_colorization, compute_indent_folds,
    compute_minimap_slice, compute_sticky_headers, compute_wrapped_lines,
    detect_unsupported_regex_syntax, expand_regex_replacement, expand_snippet, find_in_buffer,
    find_regex_in_buffer, match_bracket_at, preserve_case_replace, scan_suspicious_chars,
};
pub use folding::{
    FoldIndex, FoldRegion, FoldRegionKind, MAX_FOLD_DELIM_STACK, MAX_FOLD_RANGES,
    MAX_FOLD_SPAN_LINES, MAX_HIDDEN_FOLD_LINES, MAX_PAIR_SCAN_BYTES, auto_close_pair,
    compute_auto_indent, find_matching_bracket,
};
pub use formatter::{
    DEFAULT_FORMATTER_TIMEOUT_MS, FORMATTER_PRESET_COUNT, FORMATTER_PRESETS, FormatterError,
    FormatterExecutionPlan, FormatterPreset, FormatterSandboxPolicy, MAX_FORMATTER_STDIN_BYTES,
    build_formatter_sandbox_plan, formatter_for_extension, lookup_formatter_preset,
};
#[cfg(not(target_arch = "wasm32"))]
pub use fs_source::{
    DEFAULT_MAX_WALK_DEPTH, FsWorkspaceSource, MAX_WALK_DEPTH, MAX_WALK_DIR_ENTRIES,
    search_workspace_fs,
};
pub use height::{FenwickHeightIndex, HeightIndex};
pub use history::{
    AutoSavePolicy, LocalHistoryRing, LocalHistorySnapshot, MAX_LOCAL_HISTORY_SNAPSHOTS,
    MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_LABEL_BYTES, MAX_UNDO_BYTES, ReadOnlyGuard,
    SaveConflictStatus, detect_save_conflict,
};
pub use hooks::{
    DenyAllGate, EngineClock, EngineDiagEvent, EngineEffectIntent, EngineTelemetrySink,
    FALLBACK_SECRET_PREFIXES, LinearFallbackRedactor, MonotonicClockAdapter, NoopTelemetrySink,
    PolicyDecision, PolicyGate, RedactOutcome, SecretRedactor, StaticClock,
};
pub use ide::{
    AutoImportEdit, CodeLensAction, CodeLensItem, DiagnosticAutoFixPlan, DiagnosticSeverity,
    EditorDiagnostic, IdeCompletionState, IdeError, InlineCommandSession, InlineCommandStatus,
    InlineCommandTarget, InlineDiffHunkState, InlineDiffOverlay, InlineEditSource, JumpTarget,
    MAX_CODE_LENSES, MAX_DIAGNOSTIC_CONTEXT_LINES, MAX_DIAGNOSTIC_LINE_BYTES,
    MAX_INLINE_STREAM_BYTES, OverlayDiffHunk, SupercompleteEdit, TabAcceptOutcome,
    TabSuggestionKind, build_diagnostic_autofix, extract_code_lenses,
};
pub use json_edit::{
    JsonEditError, JsonFieldSchema, JsonValueKind, JsoncDocument, MAX_JSONC_BYTES, MAX_JSONC_DEPTH,
};
pub use macros::{
    BookmarkAnchor, BookmarkSet, DeclarativeMacro, DeleteDir, EditorMacroOp, MAX_BOOKMARKS,
    MAX_MACRO_FUEL_MS, MAX_MACRO_INSERT_TEXT_BYTES, MAX_MACRO_JSON_BYTES, MAX_MACRO_NAME_BYTES,
    MAX_MACRO_STEPS, MAX_SOFT_UNDO_ENTRIES, MacroError, MacroRecorder, MacroReplayError,
    MonotonicClock, MotionUnit, SoftUndoStack,
};
pub use markdown::{
    MAX_LATEX_NESTING_DEPTH, MAX_MARKDOWN_WYSIWYG_BYTES, MarkdownBlock, MarkdownError,
    ParsedMarkdownDoc, parse_outliner_preview, parse_safe_markdown, sanitize_latex_expr,
};
pub use math::{
    InlineMarkdownSegment, MathNode, RenderedLatexMath, parse_latex_math, render_latex_unicode,
    render_math_nodes_unicode, split_inline_markdown_math,
};
pub use modal::{
    CompoundGotoQuery, DefaultModalEngine, GhostPredictionState, GotoQuery, HelixSubMode,
    KeymapMode, LeaderHudEntry, MAX_EX_SUBST_BYTES, MAX_MACRO_REPLAY_STEPS, MAX_MODAL_CMD_BYTES,
    MAX_MODAL_COUNT, MAX_REGISTER_BYTES, ModalEngine, ModalKey, ModalOutcome, ModalRegister,
    PartialAcceptKind, TabArbitrationPolicy, TabDecision, VimSubMode, accept_prediction_partial,
    arbitrate_tab,
};
pub use modeline::{
    MAX_MODELINE_SCAN_LINES, MAX_MODELINE_TAB_SIZE, ModelineSettings, ZedExpandedSnippet,
    ZedSnippetTabstop, parse_and_expand_snippet, parse_modeline,
};
pub use multibuffer::{
    BufferId, Excerpt, ExcerptId, MultiBuffer, ReplaceOptions, ReplacePreview, ReplacePreviewItem,
    ReplaceReport, StaleExcerptStatus, apply_preserve_case,
};
pub use notebook::{
    KernelSpawnPlan, MAX_CELL_OUTPUT_BYTES, MAX_NOTEBOOK_BYTES, MAX_NOTEBOOK_CELLS,
    MAX_OUTPUTS_PER_CELL, NotebookCell, NotebookCellKind, NotebookDocument, NotebookError,
    NotebookTrustGrant, SanitizedCellOutput,
};
pub use offsets::{
    BufferRev, ByteOffset, ByteSpan, CharOffset, LspPosition, LspRange, Oid, PositionEncoding,
    RepoHashAlgo, TrustRank, Utf16UnitOffset, is_bidi_override, is_invisible_format,
    is_invisible_or_control,
};
pub use outliner::{
    BlockPreview, BlockProperty, BlockTree, CalloutBlock, CalloutKind, DocumentGrammar, InlineSpan,
    LogbookSummary, MAX_OUTLINER_BYTES, MAX_TRANSCLUSION_DEPTH, OutlinerBlock, OutlinerError,
    OutlinerLink, OutlinerLinkKind, PlanningKind, PropertyType, TaskMarker, cycle_priority_edit,
    delete_subtree_edit, detect_document_grammar, ensure_block_uuid_edit, format_logbook_duration,
    generate_deterministic_block_uuid, indent_block_edit, indent_subtree_edit,
    insert_sibling_block_edit, is_safe_property_url, link_unlinked_mention_edit,
    link_unlinked_mention_in_block_edit, live_preview_for_block, merge_with_previous_block_edit,
    move_subtree_down_edit, move_subtree_up_edit, normalize_page_slug, outdent_block_edit,
    outdent_subtree_edit, parse_block_callout, parse_block_logbook, parse_outliner,
    rename_page_wikilinks_edit, replace_block_body_edit, set_block_planning_edit,
    set_block_property_edit, split_block_edit, subtree_end_idx, toggle_block_clock_edit,
    toggle_collapsed_property_edit, toggle_task_edit, toggle_task_with_workflow_edit,
};
pub use paged::{
    FileFingerprint, MAX_PAGED_READ_BYTES, MAX_PAGED_SEARCH_MATCHES, MAX_PAGER_CACHE_BYTES,
    MemoryPagedReader, PAGER_LRU_DESKTOP_BYTES, PAGER_LRU_TUI_BYTES, PAGER_PAGE_BYTES,
    PAGER_SEARCH_OVERLAP_BYTES, PagedBuffer, PagedError, PagedReader, PagedSearchMatch,
};
pub use search::{
    BINARY_SNIFF_BYTES, DEFAULT_QUICK_OPEN_ARENA_BYTES, FuzzyMatch, GitIgnoreRules, GlobFilterSet,
    GlobPattern, InMemoryWorkspaceSource, MAX_GITIGNORE_BYTES, MAX_GITIGNORE_RULES_PER_FILE,
    MAX_GITIGNORE_TOTAL_RULES, MAX_GLOB_PATTERN_BYTES, MAX_SEARCH_PREVIEW_BYTES, QuickOpenHit,
    QuickOpenPathArena, SearchMatch, SearchQuery, WorkspaceCandidate, WorkspaceEntry,
    WorkspaceFileRead, WorkspaceSearchConfig, WorkspaceSearchError, WorkspaceSearchMatch,
    WorkspaceSearchReport, WorkspaceSearchSource, WorkspaceSearchStats, WorkspaceWalkResult,
    is_likely_binary, score_fuzzy, search_buffer, search_workspace_entries,
    search_workspace_source,
};
pub use session::{
    EditorSession, LARGE_FILE_FALLBACK_BYTES, LARGE_FILE_FALLBACK_LINES, MAX_SESSION_BATCH_EDITS,
    compute_streamed_blake3,
};
pub use tabular::{
    MAX_TABULAR_CELL_BYTES, MAX_TABULAR_COLS, MAX_TABULAR_SCAN_BYTES, MAX_TABULAR_WINDOW_ROWS,
    TabularCell, TabularDelimiter, TabularError, TabularWindow, parse_tabular_window,
};
pub use test_explorer::{
    CoveragePrefixNode, CoveragePrefixTree, FileCoverageSummary, MAX_COVERAGE_FILES,
    MAX_COVERAGE_INPUT_BYTES, MAX_TEST_CASES, MAX_TEST_FIELD_BYTES, MAX_TEST_ID_BYTES,
    TestCaseNode, TestCaseStatus, TestExplorerError, TestExplorerModel, parse_lcov,
    parse_llvm_json_coverage,
};
pub use tokens::{
    BoundedFallbackHighlighter, DEFAULT_SYNTECT_MAX_LINE_BYTES, DEFAULT_TOKENIZE_BUDGET,
    MAX_SCM_OVERLAY_BYTES, MAX_SCM_OVERLAY_RULES, MirrorText, PluginScmOverlay, ScmOverlayError,
    SyntaxFallback, SyntaxNodeSpan, TokenQuality, TokenSpan, TokenStore, TokenizeCursor,
    extract_syntax_tokens, scope_id_for_name,
};
pub use undo_tree::{
    DEFAULT_COALESCE_WINDOW_MS, EditTransaction, MAX_UNDO_NODES, UndoTree, compute_inverse_edits,
};
