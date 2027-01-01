//! Passive one-way JSON/JSONC Sublime Text importers (`FF-176`).
//!
//! Imports `.sublime-keymap`, `.sublime-project`, and `.sublime-macro` strictly on explicit
//! user action. Rejects oversized/deep inputs, blocks `SafetyCapsuleLock` overrides, filters
//! sensitive/protected project folders through `srx-policy`, ignores `build_systems`, and
//! isolates unsupported commands inside [`ImportReport`].

use crate::overlay::{KeybindingRule, SafetyCapsuleLock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use srx_editor::{DeclarativeMacro, EditorMacroOp, JsoncDocument, MAX_MACRO_STEPS};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

/// Maximum input bytes accepted by passive Sublime JSON/JSONC importers (`1 MiB`).
pub const MAX_SUBLIME_IMPORT_BYTES: usize = 1024 * 1024;

/// Maximum JSON nesting depth permitted during Sublime import.
pub const MAX_SUBLIME_JSON_DEPTH: usize = 16;

/// Maximum array/object entries permitted during Sublime import.
pub const MAX_SUBLIME_ENTRIES: usize = 2_048;

/// Maximum UTF-8 bytes accepted in a single `.sublime-snippet` `<content>` body (`64 KiB`).
pub const MAX_SUBLIME_SNIPPET_CONTENT_BYTES: usize = 64 * 1024;

/// Structured outcome summary returned by every passive Sublime importer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported_count: u32,
    pub skipped_commands: Vec<String>,
    pub rejected_paths: Vec<String>,
    pub blocked_safety_chords: Vec<String>,
}

/// Errors emitted by passive Sublime JSON/JSONC importers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SublimeImportError {
    #[error("sublime import exceeds maximum size ({limit} bytes)")]
    TooLarge { limit: usize },
    #[error("sublime import exceeds maximum nesting depth ({limit})")]
    DepthExceeded { limit: usize },
    #[error("sublime import parse error: {0}")]
    Parse(String),
    #[error("sublime import I/O error: {0}")]
    Io(String),
}

fn parse_bounded_jsonc(raw: &str) -> Result<Value, SublimeImportError> {
    if raw.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    let _doc = JsoncDocument::parse(raw)
        .map_err(|e| SublimeImportError::Parse(format!("invalid JSONC: {e}")))?;
    let stripped = JsoncDocument::strip_comments(raw)
        .map_err(|e| SublimeImportError::Parse(format!("comment strip failed: {e}")))?;
    let value: Value =
        serde_json::from_str(&stripped).map_err(|e| SublimeImportError::Parse(e.to_string()))?;
    if json_depth(&value) > MAX_SUBLIME_JSON_DEPTH {
        return Err(SublimeImportError::DepthExceeded {
            limit: MAX_SUBLIME_JSON_DEPTH,
        });
    }
    Ok(value)
}

fn json_depth(val: &Value) -> usize {
    match val {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(json_depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn map_sublime_command(cmd: &str) -> Option<&'static str> {
    match cmd {
        "find_under_expand" => Some("editor.add_next_match"),
        "find_under_expand_skip" => Some("editor.skip_next_match"),
        "find_all_under" => Some("editor.select_all_matches"),
        "soft_undo" => Some("editor.soft_undo"),
        "soft_redo" => Some("editor.soft_redo"),
        "split_selection_into_lines" => Some("editor.split_selection_into_lines"),
        "show_overlay" => Some("goto.anything"),
        "show_panel" => Some("find.in_files"),
        "toggle_bookmark" => Some("editor.toggle_bookmark"),
        "next_bookmark" => Some("editor.next_bookmark"),
        "prev_bookmark" => Some("editor.prev_bookmark"),
        "reindent" => Some("editor.reindent"),
        "wrap_lines" => Some("editor.wrap_paragraph"),
        "permute_lines" => Some("editor.permute_lines"),
        "toggle_distraction_free" => Some("view.distraction_free"),
        "toggle_comment" => Some("editor.toggle_line_comment"),
        "duplicate_line" => Some("editor.duplicate_line"),
        "delete_line" => Some("editor.delete_line"),
        "swap_line_up" => Some("editor.swap_line_up"),
        "swap_line_down" => Some("editor.swap_line_down"),
        "join_lines" => Some("editor.join_lines"),
        "indent" => Some("editor.indent_lines"),
        "unindent" => Some("editor.outdent_lines"),
        "upper_case" => Some("editor.upper_case"),
        "lower_case" => Some("editor.lower_case"),
        "title_case" => Some("editor.title_case"),
        "swap_case" => Some("editor.swap_case"),
        "transpose" => Some("editor.transpose"),
        "expand_selection" => Some("editor.expand_selection_to_line"),
        "jump_to_matching_bracket" => Some("editor.jump_to_matching_bracket"),
        "sort_lines" => Some("editor.sort_lines"),
        "find_next" => Some("editor.find_next"),
        "find_prev" => Some("editor.find_prev"),
        "copy" => Some("editor.copy"),
        "cut" => Some("editor.cut"),
        "paste" => Some("editor.paste"),
        "paste_from_history" => Some("editor.paste_from_history"),
        "replace_next" => Some("editor.replace_next"),
        "replace_all" => Some("editor.replace_all"),
        "goto_symbol" => Some("goto.symbol"),
        "goto_line" => Some("goto.line"),
        "expand_tabs" => Some("editor.convert_indentation_to_spaces"),
        "unexpand_tabs" => Some("editor.convert_indentation_to_tabs"),
        "detect_indentation" => Some("editor.detect_indentation"),
        "set_line_ending" => Some("editor.toggle_line_ending"),
        "trim_trailing_white_space" => Some("editor.trim_trailing_whitespace"),
        "ensure_newline_at_eof" => Some("editor.ensure_final_newline"),
        "toggle_setting" => Some("view.toggle_word_wrap"),
        "toggle_minimap" => Some("view.toggle_minimap"),
        "toggle_side_bar" => Some("view.toggle_sidebar"),
        "fold" => Some("editor.fold_current"),
        "unfold" => Some("editor.unfold_current"),
        "fold_all" => Some("editor.fold_all"),
        "unfold_all" => Some("editor.unfold_all"),
        "fold_by_level" => Some("editor.fold_level_2"),
        "close" => Some("editor.close_tab"),
        "reopen_last_file" => Some("editor.reopen_closed_tab"),
        "next_view" => Some("editor.next_tab"),
        "prev_view" => Some("editor.prev_tab"),
        "move_subwords_left" => Some("editor.subword_left"),
        "move_subwords_right" => Some("editor.subword_right"),
        "switch_file" => Some("editor.switch_header_source"),
        "jump_back" => Some("editor.jump_back"),
        "jump_forward" => Some("editor.jump_forward"),
        "replace_in_files" => Some("find.replace_in_files"),
        "toggle_block_comment" => Some("editor.toggle_block_comment"),
        "expand_selection_to_indentation" => Some("editor.expand_selection_to_indentation"),
        "expand_selection_to_quotes" => Some("editor.expand_selection_to_quotes"),
        "save_all" => Some("file.save_all"),
        "revert" => Some("file.revert"),
        "close_all" => Some("editor.close_all_tabs"),
        "copy_path" => Some("file.copy_path"),
        "show_at_center" => Some("view.center_cursor"),
        "scroll_lines" => Some("view.scroll_line_down"),
        "delete_word" => Some("editor.delete_word_left"),
        "delete_word_forward" => Some("editor.delete_word_right"),
        "delete_subword_left" => Some("editor.delete_subword_left"),
        "delete_subword_right" => Some("editor.delete_subword_right"),
        "slurp_find_string" => Some("editor.use_selection_for_find"),
        "slurp_replace_string" => Some("editor.use_selection_for_replace"),
        "find_under" => Some("editor.quick_find"),
        "select_all_bookmarks" => Some("editor.select_all_bookmarks"),
        "invert_selection" => Some("editor.invert_selection"),
        "expand_selection_to_paragraph" => Some("editor.expand_selection_to_paragraph"),
        "insert_nums" => Some("editor.insert_line_numbers"),
        "sort_lines_case_insensitive" => Some("editor.sort_lines_case_insensitive"),
        "close_to_right" => Some("editor.close_tabs_to_right"),
        "close_unmodified" => Some("editor.close_unmodified_tabs"),
        "select_by_index" => Some("editor.select_tab_1"),
        "set_mark" => Some("editor.set_mark"),
        "select_to_mark" => Some("editor.select_to_mark"),
        "delete_to_mark" => Some("editor.delete_to_mark"),
        "swap_with_mark" => Some("editor.swap_with_mark"),
        "clear_mark" => Some("editor.clear_mark"),
        "paste_and_indent" => Some("editor.paste_and_indent"),
        "close_tag" => Some("editor.close_tag"),
        "expand_selection_to_tag" => Some("editor.expand_selection_to_tag"),
        "convert_case_snake" => Some("editor.snake_case"),
        "convert_case_camel" => Some("editor.camel_case"),
        "convert_case_pascal" => Some("editor.pascal_case"),
        "convert_case_kebab" => Some("editor.kebab_case"),
        "remove_empty_lines" => Some("editor.remove_empty_lines"),
        "close_to_left" => Some("editor.close_tabs_to_left"),
        "wrap_with_tag" => Some("editor.wrap_with_tag"),
        "flip_selection" => Some("editor.flip_selection"),
        "align_cursors" => Some("editor.align_cursors"),
        "sort_lines_natural" => Some("editor.sort_lines_natural"),
        "collapse_blank_lines" => Some("editor.collapse_blank_lines"),
        "increment_number" => Some("editor.increment_number"),
        "decrement_number" => Some("editor.decrement_number"),
        "set_ruler_80" => Some("view.ruler_80"),
        "set_ruler_100" => Some("view.ruler_100"),
        "set_ruler_120" => Some("view.ruler_120"),
        "clear_rulers" => Some("view.ruler_off"),
        "arithmetic" => Some("editor.evaluate_arithmetic"),
        "unwrap_lines" => Some("editor.unwrap_paragraph"),
        "sort_lines_by_length" => Some("editor.sort_lines_by_length"),
        "trim_leading_white_space" => Some("editor.trim_leading_whitespace"),
        "pop_last_cursor" => Some("editor.pop_last_cursor"),
        "copy_filename" => Some("file.copy_filename"),
        "copy_relative_path" => Some("file.copy_relative_path"),
        "permute_lines_shuffle" => Some("editor.shuffle_lines"),
        "expand_selection_to_word" => Some("editor.expand_selection_to_word"),
        "expand_selection_to_brackets" => Some("editor.expand_selection_to_brackets"),
        "encode_base64" => Some("editor.encode_base64"),
        "decode_base64" => Some("editor.decode_base64"),
        "url_encode" => Some("editor.url_encode"),
        "url_decode" => Some("editor.url_decode"),
        "html_encode" => Some("editor.html_encode"),
        "html_decode" => Some("editor.html_decode"),
        "clear_bookmarks" => Some("editor.clear_bookmarks"),
        "select_all" => Some("editor.select_all"),
        "single_selection" => Some("editor.collapse_cursors"),
        "select_lines_up" => Some("editor.add_cursor_above"),
        "select_lines_down" => Some("editor.add_cursor_below"),
        "insert_line_after" => Some("editor.insert_line_after"),
        "insert_line_before" => Some("editor.insert_line_before"),
        "undo" => Some("editor.undo"),
        "redo" => Some("editor.redo"),
        "convert_case_screaming_snake" => Some("editor.screaming_snake_case"),
        "convert_case_dot" => Some("editor.dot_case"),
        "json_escape" => Some("editor.json_escape"),
        "json_unescape" => Some("editor.json_unescape"),
        "word_count" => Some("editor.word_count"),
        "rot13" => Some("editor.rot13"),
        "hex_encode" => Some("editor.hex_encode"),
        "hex_decode" => Some("editor.hex_decode"),
        "reverse_chars" => Some("editor.reverse_chars"),
        "unique_lines_case_insensitive" => Some("editor.unique_lines_case_insensitive"),
        "keep_duplicate_lines" => Some("editor.keep_duplicate_lines"),
        "cycle_quotes" => Some("editor.cycle_quotes"),
        "collapse_whitespace" => Some("editor.collapse_whitespace"),
        "delete_bookmarked_lines" => Some("editor.delete_bookmarked_lines"),
        "invert_bookmarks" => Some("editor.invert_bookmarks"),
        "convert_case_path" => Some("editor.path_case"),
        "convert_case_sentence" => Some("editor.sentence_case"),
        "convert_case_train" => Some("editor.train_case"),
        "sort_lines_by_length_desc" => Some("editor.sort_lines_by_length_desc"),
        "sort_lines_numeric" => Some("editor.sort_lines_numeric"),
        "unique_adjacent_lines" => Some("editor.unique_adjacent_lines"),
        "unwrap_delimiters" => Some("editor.unwrap_delimiters"),
        "toggle_word" => Some("editor.toggle_word"),
        "sort_selections" => Some("editor.sort_selections"),
        "reverse_selections" => Some("editor.reverse_selections"),
        "delete_unbookmarked_lines" => Some("editor.delete_unbookmarked_lines"),
        "delete_to_bol" => Some("editor.delete_to_bol"),
        "delete_to_eol" => Some("editor.delete_to_eol"),
        "json_pretty" => Some("editor.json_pretty"),
        "json_minify" => Some("editor.json_minify"),
        "json_sort_keys" => Some("editor.json_sort_keys"),
        "unicode_escape" => Some("editor.unicode_escape"),
        "unicode_unescape" => Some("editor.unicode_unescape"),
        "strip_ansi" => Some("editor.strip_ansi"),
        "trim_lines" => Some("editor.trim_lines"),
        "number_lines" => Some("editor.number_lines"),
        "strip_line_numbers" => Some("editor.strip_line_numbers"),
        "toggle_trailing_comma" => Some("editor.toggle_trailing_comma"),
        "toggle_trailing_semicolon" => Some("editor.toggle_trailing_semicolon"),
        "align_on_equals" => Some("editor.align_on_equals"),
        "align_on_colon" => Some("editor.align_on_colon"),
        "copy_bookmarked_lines" => Some("editor.copy_bookmarked_lines"),
        "quote_lines_double" => Some("editor.quote_lines_double"),
        "quote_lines_single" => Some("editor.quote_lines_single"),
        "join_lines_comma" => Some("editor.join_lines_comma"),
        "split_lines_on_comma" => Some("editor.split_lines_on_comma"),
        "blake3_hash" => Some("editor.blake3_hash"),
        "slugify" => Some("editor.slugify"),
        "regex_escape" => Some("editor.regex_escape"),
        "encode_base64url" => Some("editor.encode_base64url"),
        "decode_base64url" => Some("editor.decode_base64url"),
        "unique_selections" => Some("editor.unique_selections"),
        "cycle_brackets" => Some("editor.cycle_brackets"),
        "trim_selections" => Some("editor.trim_selections"),
        "cut_bookmarked_lines" => Some("editor.cut_bookmarked_lines"),
        "unquote_lines" => Some("editor.unquote_lines"),
        "split_lines_on_whitespace" => Some("editor.split_lines_on_whitespace"),
        "toggle_bullet_list" => Some("editor.toggle_bullet_list"),
        "toggle_todo_checkbox" => Some("editor.toggle_todo_checkbox"),
        "shell_quote" => Some("editor.shell_quote"),
        "strip_html_tags" => Some("editor.strip_html_tags"),
        "normalize_whitespace" => Some("editor.normalize_whitespace"),
        "query_string_to_json" => Some("editor.query_string_to_json"),
        "json_to_query_string" => Some("editor.json_to_query_string"),
        "drop_empty_selections" => Some("editor.drop_empty_selections"),
        "rotate_selections_forward" => Some("editor.rotate_selections_forward"),
        "rotate_selections_backward" => Some("editor.rotate_selections_backward"),
        "wrap_with_parens" => Some("editor.wrap_with_parens"),
        "wrap_with_brackets" => Some("editor.wrap_with_brackets"),
        "wrap_with_braces" => Some("editor.wrap_with_braces"),
        "wrap_with_backticks" => Some("editor.wrap_with_backticks"),
        "sort_lines_desc_case_insensitive" => Some("editor.sort_lines_desc_case_insensitive"),
        "sort_lines_natural_desc" => Some("editor.sort_lines_natural_desc"),
        "quote_lines_backtick" => Some("editor.quote_lines_backtick"),
        "join_lines_space" => Some("editor.join_lines_space"),
        "dec_to_hex" => Some("editor.dec_to_hex"),
        "hex_to_dec" => Some("editor.hex_to_dec"),
        "dec_to_bin" => Some("editor.dec_to_bin"),
        "bin_to_dec" => Some("editor.bin_to_dec"),
        "ascii_fold" => Some("editor.ascii_fold"),
        "csv_escape" => Some("editor.csv_escape"),
        "shrink_selections" => Some("editor.shrink_selections"),
        "expand_selections" => Some("editor.expand_selections"),
        "keep_first_cursor" => Some("editor.keep_first_cursor"),
        "keep_last_cursor" => Some("editor.keep_last_cursor"),
        "sort_lines_numeric_desc" => Some("editor.sort_lines_numeric_desc"),
        "sort_lines_by_word_count" => Some("editor.sort_lines_by_word_count"),
        "keep_unique_only" => Some("editor.keep_unique_only"),
        "join_lines_tab" => Some("editor.join_lines_tab"),
        "csv_unescape" => Some("editor.csv_unescape"),
        "dec_to_oct" => Some("editor.dec_to_oct"),
        "oct_to_dec" => Some("editor.oct_to_dec"),
        "sql_escape" => Some("editor.sql_escape"),
        "sql_unescape" => Some("editor.sql_unescape"),
        "strip_punctuation" => Some("editor.strip_punctuation"),
        "select_line_contents" => Some("editor.select_line_contents"),
        "select_to_bol" => Some("editor.select_to_bol"),
        "select_to_eol" => Some("editor.select_to_eol"),
        "duplicate_selections" => Some("editor.duplicate_selections"),
        "sort_lines_by_word_count_desc" => Some("editor.sort_lines_by_word_count_desc"),
        "split_lines_on_semicolon" => Some("editor.split_lines_on_semicolon"),
        "join_lines_semicolon" => Some("editor.join_lines_semicolon"),
        "toggle_blockquote" => Some("editor.toggle_blockquote"),
        "xml_escape" => Some("editor.xml_escape"),
        "xml_unescape" => Some("editor.xml_unescape"),
        "strip_digits" => Some("editor.strip_digits"),
        "keep_digits_only" => Some("editor.keep_digits_only"),
        "reverse_words" => Some("editor.reverse_words"),
        "strip_markdown" => Some("editor.strip_markdown"),
        "select_to_bof" => Some("editor.select_to_bof"),
        "select_to_eof" => Some("editor.select_to_eof"),
        "collapse_selections_to_start" => Some("editor.collapse_selections_to_start"),
        "collapse_selections_to_end" => Some("editor.collapse_selections_to_end"),
        "split_lines_on_pipe" => Some("editor.split_lines_on_pipe"),
        "join_lines_pipe" => Some("editor.join_lines_pipe"),
        "sort_lines_by_last_word" => Some("editor.sort_lines_by_last_word"),
        "trim_empty_edge_lines" => Some("editor.trim_empty_edge_lines"),
        "c_string_escape" => Some("editor.c_string_escape"),
        "c_string_unescape" => Some("editor.c_string_unescape"),
        "rot47" => Some("editor.rot47"),
        "strip_non_ascii" => Some("editor.strip_non_ascii"),
        "collapse_spaces" => Some("editor.collapse_spaces"),
        "reverse_chars_per_line" => Some("editor.reverse_chars_per_line"),
        "wrap_with_double_quotes" => Some("editor.wrap_with_double_quotes"),
        "wrap_with_single_quotes" => Some("editor.wrap_with_single_quotes"),
        "wrap_with_angle_brackets" => Some("editor.wrap_with_angle_brackets"),
        "drop_first_cursor" => Some("editor.drop_first_cursor"),
        "sort_lines_by_last_word_desc" => Some("editor.sort_lines_by_last_word_desc"),
        "split_lines_on_tab" => Some("editor.split_lines_on_tab"),
        "toggle_numbered_list" => Some("editor.toggle_numbered_list"),
        "sort_lines_by_extension" => Some("editor.sort_lines_by_extension"),
        "hex_to_bin" => Some("editor.hex_to_bin"),
        "bin_to_hex" => Some("editor.bin_to_hex"),
        "strip_control_chars" => Some("editor.strip_control_chars"),
        "keep_letters_only" => Some("editor.keep_letters_only"),
        "keep_alphanumeric" => Some("editor.keep_alphanumeric"),
        "sort_words_per_line" => Some("editor.sort_words_per_line"),
        "keep_even_cursors" => Some("editor.keep_even_cursors"),
        "keep_odd_cursors" => Some("editor.keep_odd_cursors"),
        "align_on_pipe" => Some("editor.align_on_pipe"),
        "align_on_comma" => Some("editor.align_on_comma"),
        "sort_lines_by_extension_desc" => Some("editor.sort_lines_by_extension_desc"),
        "split_lines_on_colon" => Some("editor.split_lines_on_colon"),
        "join_lines_colon" => Some("editor.join_lines_colon"),
        "double_space_lines" => Some("editor.double_space_lines"),
        "oct_to_hex" => Some("editor.oct_to_hex"),
        "hex_to_oct" => Some("editor.hex_to_oct"),
        "oct_to_bin" => Some("editor.oct_to_bin"),
        "bin_to_oct" => Some("editor.bin_to_oct"),
        "unique_words_per_line" => Some("editor.unique_words_per_line"),
        "sort_words_per_line_desc" => Some("editor.sort_words_per_line_desc"),
        "split_selections_into_words" => Some("editor.split_selections_into_words"),
        "split_selections_into_chars" => Some("editor.split_selections_into_chars"),
        "toggle_trailing_colon" => Some("editor.toggle_trailing_colon"),
        "toggle_trailing_period" => Some("editor.toggle_trailing_period"),
        _ => None,
    }
}

fn normalize_sublime_token(token: &str) -> String {
    match token.to_ascii_lowercase().as_str() {
        "super" | "primary" | "cmd" | "meta" => "Primary".to_owned(),
        "ctrl" | "control" => "Ctrl".to_owned(),
        "alt" | "option" => "Alt".to_owned(),
        "shift" => "Shift".to_owned(),
        "escape" | "esc" => "Esc".to_owned(),
        _ => token.to_owned(),
    }
}

fn normalize_sublime_chord(raw: &str) -> String {
    let mut strokes = Vec::new();
    for stroke in raw.split_whitespace() {
        if stroke == "+" {
            strokes.push("+".to_owned());
            continue;
        }
        let mut parts = Vec::new();
        let bytes = stroke.as_bytes();
        let mut start = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'+' {
                let seg = &stroke[start..idx];
                if !seg.is_empty() {
                    parts.push(normalize_sublime_token(seg));
                } else if idx > 0 && bytes[idx - 1] == b'+' {
                    parts.push("+".to_owned());
                }
                start = idx + 1;
            }
        }
        let tail = &stroke[start..];
        if !tail.is_empty() {
            parts.push(normalize_sublime_token(tail));
        }
        if !parts.is_empty() {
            strokes.push(parts.join("+"));
        }
    }
    strokes.join(" ")
}

fn is_allowed_sublime_command_id(cmd_id: &str) -> bool {
    matches!(
        cmd_id,
        "editor.add_next_match"
            | "editor.skip_next_match"
            | "editor.select_all_matches"
            | "editor.soft_undo"
            | "editor.soft_redo"
            | "editor.split_selection_into_lines"
            | "goto.anything"
            | "find.in_files"
            | "editor.toggle_bookmark"
            | "editor.next_bookmark"
            | "editor.prev_bookmark"
            | "editor.reindent"
            | "editor.wrap_paragraph"
            | "editor.permute_lines"
            | "view.distraction_free"
            | "editor.toggle_line_comment"
            | "editor.duplicate_line"
            | "editor.delete_line"
            | "editor.swap_line_up"
            | "editor.swap_line_down"
            | "editor.join_lines"
            | "editor.indent_lines"
            | "editor.outdent_lines"
            | "editor.upper_case"
            | "editor.lower_case"
            | "editor.title_case"
            | "editor.swap_case"
            | "editor.transpose"
            | "editor.expand_selection_to_line"
            | "editor.jump_to_matching_bracket"
            | "editor.sort_lines"
            | "editor.find_next"
            | "editor.find_prev"
            | "editor.copy"
            | "editor.cut"
            | "editor.paste"
            | "editor.paste_from_history"
            | "editor.replace_next"
            | "editor.replace_all"
            | "goto.symbol"
            | "goto.line"
            | "editor.convert_indentation_to_spaces"
            | "editor.convert_indentation_to_tabs"
            | "editor.detect_indentation"
            | "editor.toggle_line_ending"
            | "editor.trim_trailing_whitespace"
            | "editor.ensure_final_newline"
            | "view.toggle_word_wrap"
            | "view.toggle_minimap"
            | "view.toggle_sidebar"
            | "editor.fold_current"
            | "editor.unfold_current"
            | "editor.fold_all"
            | "editor.unfold_all"
            | "editor.fold_level_2"
            | "editor.close_tab"
            | "editor.reopen_closed_tab"
            | "editor.next_tab"
            | "editor.prev_tab"
            | "editor.subword_left"
            | "editor.subword_right"
            | "editor.switch_header_source"
            | "editor.jump_back"
            | "editor.jump_forward"
            | "find.replace_in_files"
            | "editor.toggle_block_comment"
            | "editor.expand_selection_to_indentation"
            | "editor.expand_selection_to_quotes"
            | "file.save_all"
            | "file.revert"
            | "editor.close_all_tabs"
            | "file.copy_path"
            | "view.center_cursor"
            | "view.scroll_line_down"
            | "editor.delete_word_left"
            | "editor.delete_word_right"
            | "editor.delete_subword_left"
            | "editor.delete_subword_right"
            | "editor.use_selection_for_find"
            | "editor.use_selection_for_replace"
            | "editor.quick_find"
            | "editor.select_all_bookmarks"
            | "editor.invert_selection"
            | "editor.expand_selection_to_paragraph"
            | "editor.insert_line_numbers"
            | "editor.sort_lines_case_insensitive"
            | "editor.close_tabs_to_right"
            | "editor.close_unmodified_tabs"
            | "editor.select_tab_1"
            | "editor.set_mark"
            | "editor.select_to_mark"
            | "editor.delete_to_mark"
            | "editor.swap_with_mark"
            | "editor.clear_mark"
            | "editor.paste_and_indent"
            | "editor.close_tag"
            | "editor.expand_selection_to_tag"
            | "editor.snake_case"
            | "editor.camel_case"
            | "editor.pascal_case"
            | "editor.kebab_case"
            | "editor.remove_empty_lines"
            | "editor.close_tabs_to_left"
            | "editor.wrap_with_tag"
            | "editor.flip_selection"
            | "editor.align_cursors"
            | "editor.sort_lines_natural"
            | "editor.collapse_blank_lines"
            | "editor.increment_number"
            | "editor.decrement_number"
            | "view.ruler_80"
            | "view.ruler_100"
            | "view.ruler_120"
            | "view.ruler_off"
            | "editor.evaluate_arithmetic"
            | "editor.unwrap_paragraph"
            | "editor.sort_lines_by_length"
            | "editor.trim_leading_whitespace"
            | "editor.pop_last_cursor"
            | "file.copy_filename"
            | "file.copy_relative_path"
            | "editor.shuffle_lines"
            | "editor.expand_selection_to_word"
            | "editor.expand_selection_to_brackets"
            | "editor.encode_base64"
            | "editor.decode_base64"
            | "editor.url_encode"
            | "editor.url_decode"
            | "editor.html_encode"
            | "editor.html_decode"
            | "editor.clear_bookmarks"
            | "editor.select_all"
            | "editor.collapse_cursors"
            | "editor.add_cursor_above"
            | "editor.add_cursor_below"
            | "editor.insert_line_after"
            | "editor.insert_line_before"
            | "editor.undo"
            | "editor.redo"
            | "editor.screaming_snake_case"
            | "editor.dot_case"
            | "editor.json_escape"
            | "editor.json_unescape"
            | "editor.word_count"
            | "editor.rot13"
            | "editor.hex_encode"
            | "editor.hex_decode"
            | "editor.reverse_chars"
            | "editor.unique_lines_case_insensitive"
            | "editor.keep_duplicate_lines"
            | "editor.cycle_quotes"
            | "editor.collapse_whitespace"
            | "editor.delete_bookmarked_lines"
            | "editor.invert_bookmarks"
            | "editor.path_case"
            | "editor.sentence_case"
            | "editor.train_case"
            | "editor.sort_lines_by_length_desc"
            | "editor.sort_lines_numeric"
            | "editor.unique_adjacent_lines"
            | "editor.unwrap_delimiters"
            | "editor.toggle_word"
            | "editor.sort_selections"
            | "editor.reverse_selections"
            | "editor.delete_unbookmarked_lines"
            | "editor.delete_to_bol"
            | "editor.delete_to_eol"
            | "editor.json_pretty"
            | "editor.json_minify"
            | "editor.json_sort_keys"
            | "editor.unicode_escape"
            | "editor.unicode_unescape"
            | "editor.strip_ansi"
            | "editor.trim_lines"
            | "editor.number_lines"
            | "editor.strip_line_numbers"
            | "editor.toggle_trailing_comma"
            | "editor.toggle_trailing_semicolon"
            | "editor.align_on_equals"
            | "editor.align_on_colon"
            | "editor.copy_bookmarked_lines"
            | "editor.quote_lines_double"
            | "editor.quote_lines_single"
            | "editor.join_lines_comma"
            | "editor.split_lines_on_comma"
            | "editor.blake3_hash"
            | "editor.slugify"
            | "editor.regex_escape"
            | "editor.encode_base64url"
            | "editor.decode_base64url"
            | "editor.unique_selections"
            | "editor.cycle_brackets"
            | "editor.trim_selections"
            | "editor.cut_bookmarked_lines"
            | "editor.unquote_lines"
            | "editor.split_lines_on_whitespace"
            | "editor.toggle_bullet_list"
            | "editor.toggle_todo_checkbox"
            | "editor.shell_quote"
            | "editor.strip_html_tags"
            | "editor.normalize_whitespace"
            | "editor.query_string_to_json"
            | "editor.json_to_query_string"
            | "editor.drop_empty_selections"
            | "editor.rotate_selections_forward"
            | "editor.rotate_selections_backward"
            | "editor.wrap_with_parens"
            | "editor.wrap_with_brackets"
            | "editor.wrap_with_braces"
            | "editor.wrap_with_backticks"
            | "editor.sort_lines_desc_case_insensitive"
            | "editor.sort_lines_natural_desc"
            | "editor.quote_lines_backtick"
            | "editor.join_lines_space"
            | "editor.dec_to_hex"
            | "editor.hex_to_dec"
            | "editor.dec_to_bin"
            | "editor.bin_to_dec"
            | "editor.ascii_fold"
            | "editor.csv_escape"
            | "editor.shrink_selections"
            | "editor.expand_selections"
            | "editor.keep_first_cursor"
            | "editor.keep_last_cursor"
            | "editor.sort_lines_numeric_desc"
            | "editor.sort_lines_by_word_count"
            | "editor.keep_unique_only"
            | "editor.join_lines_tab"
            | "editor.csv_unescape"
            | "editor.dec_to_oct"
            | "editor.oct_to_dec"
            | "editor.sql_escape"
            | "editor.sql_unescape"
            | "editor.strip_punctuation"
            | "editor.select_line_contents"
            | "editor.select_to_bol"
            | "editor.select_to_eol"
            | "editor.duplicate_selections"
            | "editor.sort_lines_by_word_count_desc"
            | "editor.split_lines_on_semicolon"
            | "editor.join_lines_semicolon"
            | "editor.toggle_blockquote"
            | "editor.xml_escape"
            | "editor.xml_unescape"
            | "editor.strip_digits"
            | "editor.keep_digits_only"
            | "editor.reverse_words"
            | "editor.strip_markdown"
            | "editor.select_to_bof"
            | "editor.select_to_eof"
            | "editor.collapse_selections_to_start"
            | "editor.collapse_selections_to_end"
            | "editor.split_lines_on_pipe"
            | "editor.join_lines_pipe"
            | "editor.sort_lines_by_last_word"
            | "editor.trim_empty_edge_lines"
            | "editor.c_string_escape"
            | "editor.c_string_unescape"
            | "editor.rot47"
            | "editor.strip_non_ascii"
            | "editor.collapse_spaces"
            | "editor.reverse_chars_per_line"
            | "editor.wrap_with_double_quotes"
            | "editor.wrap_with_single_quotes"
            | "editor.wrap_with_angle_brackets"
            | "editor.drop_first_cursor"
            | "editor.sort_lines_by_last_word_desc"
            | "editor.split_lines_on_tab"
            | "editor.toggle_numbered_list"
            | "editor.sort_lines_by_extension"
            | "editor.hex_to_bin"
            | "editor.bin_to_hex"
            | "editor.strip_control_chars"
            | "editor.keep_letters_only"
            | "editor.keep_alphanumeric"
            | "editor.sort_words_per_line"
            | "editor.keep_even_cursors"
            | "editor.keep_odd_cursors"
            | "editor.align_on_pipe"
            | "editor.align_on_comma"
            | "editor.sort_lines_by_extension_desc"
            | "editor.split_lines_on_colon"
            | "editor.join_lines_colon"
            | "editor.double_space_lines"
            | "editor.oct_to_hex"
            | "editor.hex_to_oct"
            | "editor.oct_to_bin"
            | "editor.bin_to_oct"
            | "editor.unique_words_per_line"
            | "editor.sort_words_per_line_desc"
            | "editor.split_selections_into_words"
            | "editor.split_selections_into_chars"
            | "editor.toggle_trailing_colon"
            | "editor.toggle_trailing_period"
    )
}

fn contains_reserved_safety_chord(chord: &str) -> bool {
    SafetyCapsuleLock::is_reserved_safety_chord(chord)
        || chord
            .split_whitespace()
            .any(SafetyCapsuleLock::is_reserved_safety_chord)
}

fn check_toml_nesting_depth(raw: &str, max_depth: usize) -> Result<(), SublimeImportError> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_basic_str = false;
    let mut in_literal_str = false;
    let mut in_comment = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        if in_basic_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_basic_str = false;
            }
            i += 1;
            continue;
        }
        if in_literal_str {
            if b == b'\'' {
                in_literal_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'#' => in_comment = true,
            b'"' => in_basic_str = true,
            b'\'' => in_literal_str = true,
            b'[' | b'{' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(SublimeImportError::DepthExceeded { limit: max_depth });
                }
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Passively imports allowlisted `.sublime-keymap` JSONC entries.
pub fn import_sublime_keymap_jsonc(
    raw: &str,
) -> Result<(Vec<KeybindingRule>, ImportReport), SublimeImportError> {
    let val = parse_bounded_jsonc(raw)?;
    let Some(items) = val.as_array() else {
        return Err(SublimeImportError::Parse(
            ".sublime-keymap root must be a JSON array".to_owned(),
        ));
    };
    let mut rules = Vec::new();
    let mut report = ImportReport::default();

    for entry in items.iter().take(MAX_SUBLIME_ENTRIES) {
        let Some(cmd) = entry.get("command").and_then(Value::as_str) else {
            continue;
        };
        let Some(keys) = entry.get("keys").and_then(Value::as_array) else {
            continue;
        };
        let raw_chord = keys
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        let chord = normalize_sublime_chord(&raw_chord);
        if chord.is_empty() {
            continue;
        }
        if contains_reserved_safety_chord(&raw_chord) || contains_reserved_safety_chord(&chord) {
            report
                .blocked_safety_chords
                .push(sanitize_metadata_line(&chord, 128));
            continue;
        }
        if raw_chord.chars().any(is_forbidden_control_or_bidi) || chord.len() > 128 {
            continue;
        }
        let Some(mapped) = map_sublime_command(cmd) else {
            report
                .skipped_commands
                .push(sanitize_metadata_line(cmd, 128));
            continue;
        };
        rules.push(KeybindingRule {
            chord,
            mode: None,
            when: None,
            command_id: mapped.to_owned(),
        });
        report.imported_count = report.imported_count.saturating_add(1);
    }

    Ok((rules, report))
}

fn is_security_sensitive_setting(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("sandbox")
        || lower.contains("security")
        || lower.contains("exec")
        || lower.contains("build")
        || lower.contains("env")
        || lower.contains("plugin")
        || lower.contains("telemetry")
}

/// Return tuple for [`import_sublime_project_jsonc`].
pub type ImportedSublimeProject = (Vec<String>, BTreeMap<String, Value>, ImportReport);

fn is_sensitive_external_path(path_str: &str) -> bool {
    let lower = path_str.replace('\\', "/").to_ascii_lowercase();
    let without_ext = lower
        .strip_prefix("//?/")
        .or_else(|| lower.strip_prefix("//./"))
        .unwrap_or(lower.as_str());
    let without_drive = match without_ext.as_bytes() {
        [drive, b':', b'/', ..] if drive.is_ascii_alphabetic() => &without_ext[3..],
        [drive, b':'] if drive.is_ascii_alphabetic() => "",
        _ => without_ext,
    };
    let trimmed = without_drive.trim_start_matches('/');
    if trimmed == "etc/shadow"
        || trimmed.starts_with("etc/shadow/")
        || trimmed == "etc/passwd"
        || trimmed.starts_with("etc/passwd/")
    {
        return true;
    }
    let segs: Vec<&str> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in &segs {
        if matches!(
            *seg,
            ".git"
                | ".ssh"
                | ".gnupg"
                | ".aws"
                | ".kube"
                | ".srx"
                | ".env"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
        ) || seg.starts_with(".env.")
            || seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p12")
            || seg.ends_with(".pfx")
            || seg.ends_with(".kdbx")
        {
            return true;
        }
    }
    false
}

fn is_valid_sublime_setting(key: &str, v: &Value) -> bool {
    match key {
        "tab_size" => v.as_u64().is_some_and(|n| (1..=16).contains(&n)),
        "font_size" => v
            .as_f64()
            .is_some_and(|f| f.is_finite() && (6.0..=96.0).contains(&f)),
        "translate_tabs_to_spaces"
        | "draw_minimap_border"
        | "trim_trailing_white_space_on_save"
        | "ensure_newline_at_eof_on_save" => v.is_boolean(),
        "word_wrap" => v.is_boolean() || v.as_str() == Some("auto"),
        "rulers" => v.as_array().is_some_and(|arr| {
            arr.len() <= 32
                && arr
                    .iter()
                    .all(|item| item.as_u64().is_some_and(|n| (1..=500).contains(&n)))
        }),
        _ => false,
    }
}

/// Typed, allowlisted Sublime editor settings extracted from `ImportedSublimeBundle::settings`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SublimeEditorSettings {
    pub tab_size: Option<u8>,
    pub translate_tabs_to_spaces: Option<bool>,
    pub word_wrap: Option<bool>,
    pub trim_trailing_whitespace_on_save: Option<bool>,
    pub ensure_newline_at_eof_on_save: Option<bool>,
    pub draw_minimap_border: Option<bool>,
    pub rulers: Vec<u16>,
}

/// Extracts typed, validated editor settings from a Sublime `[settings]` map.
#[must_use]
pub fn extract_sublime_editor_settings(
    settings: &BTreeMap<String, Value>,
) -> SublimeEditorSettings {
    SublimeEditorSettings {
        tab_size: settings
            .get("tab_size")
            .and_then(Value::as_u64)
            .and_then(|n| (1..=16).contains(&n).then_some(n as u8)),
        translate_tabs_to_spaces: settings
            .get("translate_tabs_to_spaces")
            .and_then(Value::as_bool),
        word_wrap: settings.get("word_wrap").and_then(|v| match v {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s == "auto" => Some(true),
            _ => None,
        }),
        trim_trailing_whitespace_on_save: settings
            .get("trim_trailing_white_space_on_save")
            .and_then(Value::as_bool),
        ensure_newline_at_eof_on_save: settings
            .get("ensure_newline_at_eof_on_save")
            .and_then(Value::as_bool),
        draw_minimap_border: settings.get("draw_minimap_border").and_then(Value::as_bool),
        rulers: settings
            .get("rulers")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_u64)
                    .filter(|n| (1..=500).contains(n))
                    .take(32)
                    .map(|n| n as u16)
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// Passively imports safe folders and editor preferences from `.sublime-project` JSONC.
///
/// Ignores `build_systems`. Rejects sensitive/protected paths and requires `allow_external_roots`
/// for folders outside `project_root`.
pub fn import_sublime_project_jsonc(
    raw: &str,
    project_root: &str,
    allow_external_roots: bool,
) -> Result<ImportedSublimeProject, SublimeImportError> {
    let val = parse_bounded_jsonc(raw)?;
    let Some(obj) = val.as_object() else {
        return Err(SublimeImportError::Parse(
            ".sublime-project root must be a JSON object".to_owned(),
        ));
    };
    let mut folders = Vec::new();
    let mut settings = BTreeMap::new();
    let mut report = ImportReport::default();

    if obj.contains_key("build_systems") {
        report.skipped_commands.push("build_systems".to_owned());
    }

    let root_norm = Path::new(project_root);
    if let Some(arr) = obj.get("folders").and_then(Value::as_array) {
        for item in arr.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(path_str) = item.get("path").and_then(Value::as_str) else {
                continue;
            };
            if path_str.trim().is_empty()
                || path_str.trim() != path_str
                || path_str.contains('\0')
                || path_str.contains('\\')
                || path_str.contains(':')
                || path_str.chars().any(is_forbidden_control_or_bidi)
            {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            let is_external = path_str.contains("..")
                || (Path::new(path_str).is_absolute()
                    && !Path::new(path_str).starts_with(root_norm));
            if is_external && !allow_external_roots {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            if !is_external
                && (srx_policy::is_sensitive_search_path(path_str)
                    || srx_policy::is_protected_path(path_str))
            {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            if is_sensitive_external_path(path_str) {
                report.rejected_paths.push(path_str.to_owned());
                continue;
            }
            folders.push(path_str.to_owned());
            report.imported_count = report.imported_count.saturating_add(1);
        }
    }

    if let Some(map) = obj.get("settings").and_then(Value::as_object) {
        for (k, v) in map.iter().take(MAX_SUBLIME_ENTRIES) {
            if k.chars().any(is_forbidden_control_or_bidi)
                || is_security_sensitive_setting(k)
                || !is_valid_sublime_setting(k, v)
            {
                report
                    .skipped_commands
                    .push(format!("setting:{}", sanitize_metadata_line(k, 128)));
                continue;
            }
            settings.insert(k.clone(), v.clone());
            report.imported_count = report.imported_count.saturating_add(1);
        }
    }

    Ok((folders, settings, report))
}

/// Passively imports allowlisted `.sublime-macro` steps into a closed [`DeclarativeMacro`].
pub fn import_sublime_macro_jsonc(
    raw: &str,
    name: &str,
) -> Result<(DeclarativeMacro, ImportReport), SublimeImportError> {
    let val = parse_bounded_jsonc(raw)?;
    let Some(items) = val.as_array() else {
        return Err(SublimeImportError::Parse(
            ".sublime-macro root must be a JSON array".to_owned(),
        ));
    };
    let mut steps = Vec::new();
    let mut report = ImportReport::default();
    let mut total_insert_bytes = 0usize;

    for entry in items.iter().take(MAX_MACRO_STEPS.min(MAX_SUBLIME_ENTRIES)) {
        let Some(cmd) = entry.get("command").and_then(Value::as_str) else {
            continue;
        };
        let op = match cmd {
            "insert" => entry
                .get("args")
                .and_then(|a| a.get("characters"))
                .and_then(Value::as_str)
                .filter(|s| {
                    s.len() <= MAX_SUBLIME_SNIPPET_CONTENT_BYTES
                        && total_insert_bytes.saturating_add(s.len())
                            <= MAX_SUBLIME_SNIPPET_CONTENT_BYTES
                        && !contains_forbidden_body_char(s)
                })
                .map(|s| {
                    total_insert_bytes = total_insert_bytes.saturating_add(s.len());
                    EditorMacroOp::InsertText { text: s.to_owned() }
                }),
            "find_under_expand" => Some(EditorMacroOp::AddNextMatch),
            "find_under_expand_skip" => Some(EditorMacroOp::SkipNextMatch),
            "find_all_under" => Some(EditorMacroOp::SelectAllMatches),
            "toggle_bookmark" => Some(EditorMacroOp::ToggleBookmark),
            "find_next" => Some(EditorMacroOp::FindNext),
            "find_prev" => Some(EditorMacroOp::FindPrev),
            "reindent" => Some(EditorMacroOp::Reindent),
            _ => None,
        };
        if let Some(op) = op {
            steps.push(op);
            report.imported_count = report.imported_count.saturating_add(1);
        } else {
            report
                .skipped_commands
                .push(sanitize_metadata_line(cmd, 128));
        }
    }

    let safe_name = sanitize_metadata_line(name, 128);
    let macro_name = if safe_name.is_empty() {
        "unnamed-macro".to_owned()
    } else {
        safe_name
    };

    Ok((
        DeclarativeMacro {
            name: macro_name,
            steps,
        },
        report,
    ))
}

/// Passively imported `.sublime-snippet` definition (zero DTD/XXE/entity expansion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SublimeSnippet {
    pub content: String,
    pub tab_trigger: String,
    pub scope: Option<String>,
    pub description: Option<String>,
}

impl SublimeSnippet {
    /// Converts this imported Sublime snippet into a shared [`crate::ZedSnippetEntry`].
    #[must_use]
    pub fn to_zed_snippet_entry(&self) -> crate::ZedSnippetEntry {
        crate::ZedSnippetEntry {
            name: self
                .description
                .clone()
                .unwrap_or_else(|| self.tab_trigger.clone()),
            prefixes: vec![self.tab_trigger.clone()],
            body: self.content.clone(),
            description: self.description.clone(),
        }
    }
}

/// One scoped syntax rule inside a passively imported `.sublime-color-scheme`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SublimeColorRule {
    pub name: Option<String>,
    pub scope: String,
    pub foreground: Option<String>,
    pub background: Option<String>,
    pub font_style: Option<String>,
}

/// Passively imported `.sublime-color-scheme` JSONC palette and rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SublimeColorScheme {
    pub name: String,
    pub variables: BTreeMap<String, String>,
    pub globals: BTreeMap<String, String>,
    pub rules: Vec<SublimeColorRule>,
    /// `true` when both `globals.foreground` and `globals.background` exist and pass WCAG AA (`>= 4.5`).
    pub wcag_aa_globals_ok: Option<bool>,
}

/// Resolved WCAG AA-verified syntax token style from a [`SublimeColorScheme`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SublimeResolvedTokenStyle {
    pub foreground_rgb: [u8; 3],
    pub bold: bool,
    pub italic: bool,
}

fn scope_selector_matches(candidate: &str, selector: &str) -> bool {
    !selector.is_empty()
        && (candidate == selector
            || (candidate.starts_with(selector)
                && candidate.as_bytes().get(selector.len()) == Some(&b'.')))
}

impl SublimeColorScheme {
    /// Returns `(foreground_rgb, background_rgb)` only when WCAG AA globals pass (`>= 4.5`).
    #[must_use]
    pub fn verified_canvas_rgb(&self) -> Option<([u8; 3], [u8; 3])> {
        if self.wcag_aa_globals_ok != Some(true) {
            return None;
        }
        let fg = self
            .globals
            .get("foreground")
            .and_then(|s| parse_rgb_triplet(s))?;
        let bg = self
            .globals
            .get("background")
            .and_then(|s| parse_rgb_triplet(s))?;
        if srx_icons::palette::contrast_ratio(fg, bg) < 4.5 {
            return None;
        }
        Some(([fg.r, fg.g, fg.b], [bg.r, bg.g, bg.b]))
    }

    /// Resolves the highest-specificity WCAG AA-verified token style for `candidate_scopes`.
    #[must_use]
    pub fn resolve_scope_style(
        &self,
        candidate_scopes: &[&str],
        canvas_bg_rgb: [u8; 3],
    ) -> Option<SublimeResolvedTokenStyle> {
        let bg = srx_icons::palette::Rgb {
            r: canvas_bg_rgb[0],
            g: canvas_bg_rgb[1],
            b: canvas_bg_rgb[2],
        };
        let mut best: Option<(usize, SublimeResolvedTokenStyle)> = None;
        for rule in &self.rules {
            let Some(fg_hex) = rule.foreground.as_deref() else {
                continue;
            };
            let Some(fg_rgb) = parse_rgb_triplet(fg_hex) else {
                continue;
            };
            if srx_icons::palette::contrast_ratio(fg_rgb, bg) < 4.5 {
                continue;
            }
            let mut rule_best_len: Option<usize> = None;
            for selector in rule.scope.split(',').map(str::trim) {
                if candidate_scopes
                    .iter()
                    .any(|cand| scope_selector_matches(cand, selector))
                {
                    let len = selector.len();
                    if rule_best_len.is_none_or(|cur| len > cur) {
                        rule_best_len = Some(len);
                    }
                }
            }
            let Some(spec) = rule_best_len else {
                continue;
            };
            if best.is_none_or(|(cur_spec, _)| spec >= cur_spec) {
                let font_style = rule.font_style.as_deref().unwrap_or("");
                let bold = font_style.split_whitespace().any(|t| t == "bold");
                let italic = font_style.split_whitespace().any(|t| t == "italic");
                best = Some((
                    spec,
                    SublimeResolvedTokenStyle {
                        foreground_rgb: [fg_rgb.r, fg_rgb.g, fg_rgb.b],
                        bold,
                        italic,
                    },
                ));
            }
        }
        best.map(|(_, style)| style)
    }
}

/// Parsed `<config_dir>/sublime.toml` bundle with re-validated safety and WCAG guards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportedSublimeBundle {
    pub keybindings: Vec<KeybindingRule>,
    pub settings: BTreeMap<String, Value>,
    pub snippets: Vec<SublimeSnippet>,
    pub color_schemes: Vec<SublimeColorScheme>,
}

fn toml_scalar_to_json(val: &toml_edit::Value) -> Option<Value> {
    if let Some(b) = val.as_bool() {
        Some(Value::Bool(b))
    } else if let Some(i) = val.as_integer() {
        Some(Value::from(i))
    } else if let Some(f) = val.as_float() {
        serde_json::Number::from_f64(f).map(Value::Number)
    } else {
        val.as_str()
            .filter(|s| s.len() <= 256 && !s.chars().any(is_forbidden_control_or_bidi))
            .map(|s| Value::String(s.to_owned()))
    }
}

/// Parses `<config_dir>/sublime.toml` and re-applies `SafetyCapsuleLock` and WCAG AA guards.
pub fn parse_imported_sublime_bundle_toml(
    raw: &str,
) -> Result<ImportedSublimeBundle, SublimeImportError> {
    if raw.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    if raw.contains('\0') {
        return Err(SublimeImportError::Parse(
            "sublime.toml contains embedded NUL byte".to_owned(),
        ));
    }
    check_toml_nesting_depth(raw, MAX_SUBLIME_JSON_DEPTH)?;
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| SublimeImportError::Parse(e.to_string()))?;

    let mut bundle = ImportedSublimeBundle::default();

    if let Some(settings_tbl) = doc.get("settings").and_then(toml_edit::Item::as_table) {
        for (k, item) in settings_tbl.iter().take(MAX_SUBLIME_ENTRIES) {
            if k.chars().any(is_forbidden_control_or_bidi) {
                continue;
            }
            let key = sanitize_metadata_line(k, 128);
            if key.is_empty() || is_security_sensitive_setting(&key) {
                continue;
            }
            let Some(val) = item.as_value() else {
                continue;
            };
            let json_val = if let Some(arr) = val.as_array() {
                if arr.len() > MAX_SUBLIME_ENTRIES {
                    continue;
                }
                let mut elems = Vec::with_capacity(arr.len());
                let mut all_valid = true;
                for elem in arr.iter() {
                    if let Some(v) = toml_scalar_to_json(elem) {
                        elems.push(v);
                    } else {
                        all_valid = false;
                        break;
                    }
                }
                if !all_valid {
                    continue;
                }
                Value::Array(elems)
            } else if let Some(scalar) = toml_scalar_to_json(val) {
                scalar
            } else {
                continue;
            };
            if !is_valid_sublime_setting(&key, &json_val) {
                continue;
            }
            bundle.settings.insert(key, json_val);
        }
    }

    if let Some(kb_list) = doc
        .get("keybindings")
        .and_then(toml_edit::Item::as_array_of_tables)
    {
        for tbl in kb_list.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(raw_chord) = tbl.get("chord").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let Some(raw_cmd) = tbl.get("command").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let chord = sanitize_metadata_line(&normalize_sublime_chord(raw_chord), 128);
            let command_id = sanitize_metadata_line(raw_cmd, 128);
            if chord.is_empty() || command_id.is_empty() {
                continue;
            }
            if !is_allowed_sublime_command_id(&command_id) {
                continue;
            }
            if contains_reserved_safety_chord(raw_chord) || contains_reserved_safety_chord(&chord) {
                continue;
            }
            bundle.keybindings.push(KeybindingRule {
                chord,
                mode: None,
                when: None,
                command_id,
            });
        }
    }

    if let Some(snip_list) = doc
        .get("snippets")
        .and_then(toml_edit::Item::as_array_of_tables)
    {
        for tbl in snip_list.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(raw_trigger) = tbl.get("tab_trigger").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let Some(raw_content) = tbl.get("content").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let tab_trigger = sanitize_metadata_line(raw_trigger, 64);
            if tab_trigger.is_empty()
                || raw_content.is_empty()
                || raw_content.len() > MAX_SUBLIME_SNIPPET_CONTENT_BYTES
                || contains_forbidden_body_char(raw_content)
            {
                continue;
            }
            let scope = tbl
                .get("scope")
                .and_then(toml_edit::Item::as_str)
                .map(|s| sanitize_metadata_line(s, 128))
                .filter(|s| !s.is_empty());
            let description = tbl
                .get("description")
                .and_then(toml_edit::Item::as_str)
                .map(|s| sanitize_metadata_line(s, 256))
                .filter(|s| !s.is_empty());
            bundle.snippets.push(SublimeSnippet {
                content: raw_content.to_owned(),
                tab_trigger,
                scope,
                description,
            });
        }
    }

    if let Some(scheme_list) = doc
        .get("color_schemes")
        .and_then(toml_edit::Item::as_array_of_tables)
    {
        for tbl in scheme_list.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(raw_name) = tbl.get("name").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let name = sanitize_metadata_line(raw_name, 128);
            if name.is_empty() {
                continue;
            }
            let mut globals = BTreeMap::new();
            if let Some(globals_tbl) = tbl.get("globals").and_then(toml_edit::Item::as_table) {
                for (k, item) in globals_tbl.iter().take(MAX_SUBLIME_ENTRIES) {
                    let key = sanitize_metadata_line(k, 64);
                    if key.is_empty() {
                        continue;
                    }
                    if let Some(val_str) = item.as_str()
                        && let Some(hex) = normalize_hex_color(val_str)
                    {
                        globals.insert(key, hex);
                    }
                }
            }
            let wcag_aa_globals_ok = match (globals.get("foreground"), globals.get("background")) {
                (Some(fg), Some(bg)) => match (parse_rgb_triplet(fg), parse_rgb_triplet(bg)) {
                    (Some(fg_rgb), Some(bg_rgb)) => {
                        Some(srx_icons::palette::contrast_ratio(fg_rgb, bg_rgb) >= 4.5)
                    }
                    _ => None,
                },
                _ => None,
            };
            let mut rules = Vec::new();
            if let Some(rule_list) = tbl
                .get("rules")
                .and_then(toml_edit::Item::as_array_of_tables)
            {
                for rule_tbl in rule_list.iter().take(MAX_SUBLIME_ENTRIES) {
                    let Some(raw_scope) = rule_tbl.get("scope").and_then(toml_edit::Item::as_str)
                    else {
                        continue;
                    };
                    let scope = sanitize_metadata_line(raw_scope, 256);
                    if scope.is_empty() {
                        continue;
                    }
                    let rule_name = rule_tbl
                        .get("name")
                        .and_then(toml_edit::Item::as_str)
                        .map(|s| sanitize_metadata_line(s, 128))
                        .filter(|s| !s.is_empty());
                    let foreground = rule_tbl
                        .get("foreground")
                        .and_then(toml_edit::Item::as_str)
                        .and_then(normalize_hex_color);
                    let background = rule_tbl
                        .get("background")
                        .and_then(toml_edit::Item::as_str)
                        .and_then(normalize_hex_color);
                    let font_style = rule_tbl
                        .get("font_style")
                        .and_then(toml_edit::Item::as_str)
                        .and_then(sanitize_font_style);
                    rules.push(SublimeColorRule {
                        name: rule_name,
                        scope,
                        foreground,
                        background,
                        font_style,
                    });
                }
            }
            bundle.color_schemes.push(SublimeColorScheme {
                name,
                variables: BTreeMap::new(),
                globals,
                rules,
                wcag_aa_globals_ok,
            });
        }
    }

    Ok(bundle)
}

/// Safely loads `<config_dir>/sublime.toml`, rejecting symlinks, non-regular files, and oversized inputs.
pub fn load_sublime_bundle_file(
    path: &Path,
) -> Result<Option<ImportedSublimeBundle>, SublimeImportError> {
    use std::io::Read;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = std::fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(SublimeImportError::Io(
            "refusing symlink or non-directory config parent".to_owned(),
        ));
    }

    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SublimeImportError::Io(e.to_string())),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(SublimeImportError::Io(format!(
            "refusing symlink or non-regular sublime bundle: {}",
            path.display()
        )));
    }

    let file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| SublimeImportError::Io(e.to_string()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| SublimeImportError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(SublimeImportError::Io(format!(
            "opened sublime bundle is not a regular file: {}",
            path.display()
        )));
    }
    if opened_meta.len() > MAX_SUBLIME_IMPORT_BYTES as u64 {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }

    let mut bytes = Vec::new();
    file.take((MAX_SUBLIME_IMPORT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| SublimeImportError::Io(e.to_string()))?;
    if bytes.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    let raw = String::from_utf8(bytes)
        .map_err(|e| SublimeImportError::Parse(format!("sublime bundle is not UTF-8: {e}")))?;
    parse_imported_sublime_bundle_toml(&raw).map(Some)
}

fn is_forbidden_control_or_bidi(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn contains_forbidden_body_char(s: &str) -> bool {
    s.chars()
        .any(|ch| !matches!(ch, '\n' | '\r' | '\t') && is_forbidden_control_or_bidi(ch))
}

fn sanitize_metadata_line(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if is_forbidden_control_or_bidi(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

fn decode_xml_basic_entities(raw: &str) -> Result<String, SublimeImportError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        let Some(semi) = after.find(';') else {
            return Err(SublimeImportError::Parse(
                "unterminated XML entity reference".to_owned(),
            ));
        };
        let entity = &after[..semi];
        match entity {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                return Err(SublimeImportError::Parse(format!(
                    "unsupported XML entity `&{other};`"
                )));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn find_outside_cdata(haystack: &str, needle: &str) -> Option<usize> {
    let mut pos = 0usize;
    while pos < haystack.len() {
        let rest = &haystack[pos..];
        let next_cdata = rest.find("<![CDATA[");
        let next_needle = rest.find(needle);
        match (next_cdata, next_needle) {
            (Some(c), Some(n)) if n < c => return Some(pos + n),
            (None, Some(n)) => return Some(pos + n),
            (Some(c), _) => {
                let after = pos + c + "<![CDATA[".len();
                let end = haystack[after..].find("]]>")?;
                pos = after + end + 3;
            }
            (None, None) => return None,
        }
    }
    None
}

fn count_tags_outside_cdata(haystack: &str) -> usize {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < haystack.len() {
        let rest = &haystack[pos..];
        if let Some(c) = rest.find("<![CDATA[") {
            count += rest[..c].matches('<').count();
            let after = pos + c + "<![CDATA[".len();
            if let Some(end) = haystack[after..].find("]]>") {
                pos = after + end + 3;
            } else {
                return count + haystack[after..].matches('<').count();
            }
        } else {
            count += rest.matches('<').count();
            break;
        }
    }
    count
}

fn extract_xml_tag_body<'a>(
    xml: &'a str,
    tag: &str,
) -> Result<Option<&'a str>, SublimeImportError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(start) = find_outside_cdata(xml, &open) else {
        return Ok(None);
    };
    let after_open = &xml[start + open.len()..];
    let Some(end) = find_outside_cdata(after_open, &close) else {
        return Err(SublimeImportError::Parse(format!(
            "unclosed <{tag}> element"
        )));
    };
    let trailing = &after_open[end + close.len()..];
    if find_outside_cdata(trailing, &open).is_some() {
        return Err(SublimeImportError::Parse(format!(
            "duplicate <{tag}> element"
        )));
    }
    Ok(Some(&after_open[..end]))
}

fn decode_snippet_content(raw_body: &str) -> Result<String, SublimeImportError> {
    let trimmed = raw_body.trim();
    let inner = if let Some(after_start) = trimmed.strip_prefix("<![CDATA[") {
        let Some(end) = after_start.find("]]>") else {
            return Err(SublimeImportError::Parse(
                "unterminated CDATA section".to_owned(),
            ));
        };
        if !after_start[end + 3..].trim().is_empty() {
            return Err(SublimeImportError::Parse(
                "unexpected trailing content after CDATA".to_owned(),
            ));
        }
        after_start[..end].to_owned()
    } else {
        decode_xml_basic_entities(trimmed)?
    };
    if inner.is_empty() {
        return Err(SublimeImportError::Parse(
            "snippet <content> must not be empty".to_owned(),
        ));
    }
    if inner.len() > MAX_SUBLIME_SNIPPET_CONTENT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_SNIPPET_CONTENT_BYTES,
        });
    }
    if contains_forbidden_body_char(&inner) {
        return Err(SublimeImportError::Parse(
            "snippet <content> contains forbidden control, BiDi, or invisible characters"
                .to_owned(),
        ));
    }
    Ok(inner)
}

fn validate_xml_processing_instructions(raw: &str) -> Result<(), SublimeImportError> {
    let mut pos = 0usize;
    let mut seen_decl = false;
    while pos < raw.len() {
        let rest = &raw[pos..];
        let next_cdata = rest.find("<![CDATA[");
        let next_pi = rest.find("<?");
        match (next_cdata, next_pi) {
            (Some(c), Some(p)) if c < p => {
                let after = pos + c + "<![CDATA[".len();
                let end = raw[after..].find("]]>").ok_or_else(|| {
                    SublimeImportError::Parse("unterminated CDATA section".to_owned())
                })?;
                pos = after + end + 3;
            }
            (_, Some(p)) => {
                let abs = pos + p;
                let before = raw[..abs].trim();
                let after = &raw[abs..];
                let is_xml_decl = after.len() >= 6
                    && after[..5].eq_ignore_ascii_case("<?xml")
                    && after.as_bytes()[5].is_ascii_whitespace();
                if seen_decl || !before.is_empty() || !is_xml_decl {
                    return Err(SublimeImportError::Parse(
                        "forbidden XML processing instruction".to_owned(),
                    ));
                }
                let close = after.find("?>").ok_or_else(|| {
                    SublimeImportError::Parse("unterminated XML declaration".to_owned())
                })?;
                seen_decl = true;
                pos = abs + close + 2;
            }
            (Some(c), None) => {
                let after = pos + c + "<![CDATA[".len();
                let end = raw[after..].find("]]>").ok_or_else(|| {
                    SublimeImportError::Parse("unterminated CDATA section".to_owned())
                })?;
                pos = after + end + 3;
            }
            (None, None) => break,
        }
    }
    Ok(())
}

/// Passively imports a `.sublime-snippet` XML document without DTD, XXE, or entity expansion.
pub fn import_sublime_snippet_xml(
    raw: &str,
) -> Result<(SublimeSnippet, ImportReport), SublimeImportError> {
    if raw.len() > MAX_SUBLIME_IMPORT_BYTES {
        return Err(SublimeImportError::TooLarge {
            limit: MAX_SUBLIME_IMPORT_BYTES,
        });
    }
    let upper = raw.to_ascii_uppercase();
    for forbidden in [
        "<!DOCTYPE",
        "<!ENTITY",
        "<?XML-STYLESHEET",
        "<!ELEMENT",
        "<!ATTLIST",
        "<!NOTATION",
    ] {
        if upper.contains(forbidden) {
            return Err(SublimeImportError::Parse(format!(
                "forbidden XML construct `{forbidden}`"
            )));
        }
    }
    validate_xml_processing_instructions(raw)?;
    let Some(snippet_body) = extract_xml_tag_body(raw, "snippet")? else {
        return Err(SublimeImportError::Parse(
            "missing <snippet> root element".to_owned(),
        ));
    };
    // Reject unexpected excessive tag nesting outside CDATA sections inside <snippet>.
    let max_depth = count_tags_outside_cdata(snippet_body);
    if max_depth > MAX_SUBLIME_JSON_DEPTH * 2 {
        return Err(SublimeImportError::DepthExceeded {
            limit: MAX_SUBLIME_JSON_DEPTH,
        });
    }
    let Some(raw_content) = extract_xml_tag_body(snippet_body, "content")? else {
        return Err(SublimeImportError::Parse(
            "missing <content> element".to_owned(),
        ));
    };
    let content = decode_snippet_content(raw_content)?;
    let Some(raw_trigger) = extract_xml_tag_body(snippet_body, "tabTrigger")? else {
        return Err(SublimeImportError::Parse(
            "missing <tabTrigger> element".to_owned(),
        ));
    };
    let tab_trigger = sanitize_metadata_line(&decode_xml_basic_entities(raw_trigger)?, 128);
    if tab_trigger.is_empty() {
        return Err(SublimeImportError::Parse(
            "snippet <tabTrigger> must not be empty".to_owned(),
        ));
    }
    let scope = match extract_xml_tag_body(snippet_body, "scope")? {
        Some(s) => {
            let clean = sanitize_metadata_line(&decode_xml_basic_entities(s)?, 256);
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };
    let description = match extract_xml_tag_body(snippet_body, "description")? {
        Some(d) => {
            let clean = sanitize_metadata_line(&decode_xml_basic_entities(d)?, 256);
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };

    let report = ImportReport {
        imported_count: 1,
        ..ImportReport::default()
    };
    Ok((
        SublimeSnippet {
            content,
            tab_trigger,
            scope,
            description,
        },
        report,
    ))
}

fn normalize_hex_color(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix('#')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    match lower.len() {
        3 => {
            let mut out = String::with_capacity(7);
            out.push('#');
            for ch in lower.chars() {
                out.push(ch);
                out.push(ch);
            }
            Some(out)
        }
        6 | 8 => Some(format!("#{lower}")),
        _ => None,
    }
}

fn parse_rgb_triplet(hex: &str) -> Option<srx_icons::palette::Rgb> {
    let h = hex.strip_prefix('#')?;
    if h.len() != 6 && h.len() != 8 {
        return None;
    }
    let r = u8::from_str_radix(&h[0..2], 16).ok()?;
    let g = u8::from_str_radix(&h[2..4], 16).ok()?;
    let b = u8::from_str_radix(&h[4..6], 16).ok()?;
    Some(srx_icons::palette::Rgb { r, g, b })
}

fn resolve_scheme_color(raw: &str, variables: &BTreeMap<String, String>) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(hex) = normalize_hex_color(trimmed) {
        return Some(hex);
    }
    let inner = trimmed.strip_prefix("var(")?.strip_suffix(')')?.trim();
    // Single-pass lookup prevents recursive variable cycles.
    variables.get(inner).cloned()
}

fn sanitize_font_style(raw: &str) -> Option<String> {
    let allowed = raw
        .split_whitespace()
        .filter(|tok| matches!(*tok, "bold" | "italic" | "underline" | "stippled_underline"))
        .collect::<Vec<_>>();
    (!allowed.is_empty()).then(|| allowed.join(" "))
}

/// Passively imports a `.sublime-color-scheme` JSONC file with strict hex validation and WCAG AA check.
pub fn import_sublime_color_scheme_jsonc(
    raw: &str,
) -> Result<(SublimeColorScheme, ImportReport), SublimeImportError> {
    let value = parse_bounded_jsonc(raw)?;
    let Some(obj) = value.as_object() else {
        return Err(SublimeImportError::Parse(
            "color scheme root must be a JSON object".to_owned(),
        ));
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(|s| sanitize_metadata_line(s, 128))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Imported Sublime Scheme".to_owned());

    let mut report = ImportReport::default();
    let mut variables = BTreeMap::new();
    if let Some(vars_obj) = obj.get("variables").and_then(Value::as_object) {
        for (k, v) in vars_obj.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(val_str) = v.as_str() else {
                report.skipped_commands.push(format!("variable:{k}"));
                continue;
            };
            let clean_k = sanitize_metadata_line(k, 64);
            if clean_k.is_empty() {
                report.skipped_commands.push(format!("variable:{k}"));
                continue;
            }
            if let Some(hex) = normalize_hex_color(val_str) {
                variables.insert(clean_k, hex);
            } else {
                report.skipped_commands.push(format!("variable:{k}"));
            }
        }
    }

    let mut globals = BTreeMap::new();
    if let Some(globals_obj) = obj.get("globals").and_then(Value::as_object) {
        for (k, v) in globals_obj.iter().take(MAX_SUBLIME_ENTRIES) {
            let Some(val_str) = v.as_str() else {
                report.skipped_commands.push(format!("global:{k}"));
                continue;
            };
            let clean_k = sanitize_metadata_line(k, 64);
            if clean_k.is_empty() {
                report.skipped_commands.push(format!("global:{k}"));
                continue;
            }
            if let Some(hex) = resolve_scheme_color(val_str, &variables) {
                globals.insert(clean_k, hex);
                report.imported_count = report.imported_count.saturating_add(1);
            } else {
                report.skipped_commands.push(format!("global:{k}"));
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(rule_items) = obj.get("rules").and_then(Value::as_array) {
        for (idx, item) in rule_items.iter().take(MAX_SUBLIME_ENTRIES).enumerate() {
            let Some(rule_obj) = item.as_object() else {
                report.skipped_commands.push(format!("rule:{idx}"));
                continue;
            };
            let Some(raw_scope) = rule_obj.get("scope").and_then(Value::as_str) else {
                report
                    .skipped_commands
                    .push(format!("rule:{idx}:missing_scope"));
                continue;
            };
            let scope = sanitize_metadata_line(raw_scope, 256);
            if scope.is_empty() {
                report
                    .skipped_commands
                    .push(format!("rule:{idx}:empty_scope"));
                continue;
            }
            let rule_name = rule_obj
                .get("name")
                .and_then(Value::as_str)
                .map(|s| sanitize_metadata_line(s, 128))
                .filter(|s| !s.is_empty());
            let foreground = match rule_obj.get("foreground").and_then(Value::as_str) {
                Some(raw_fg) => match resolve_scheme_color(raw_fg, &variables) {
                    Some(hex) => Some(hex),
                    None => {
                        report
                            .skipped_commands
                            .push(format!("rule:{idx}:foreground"));
                        None
                    }
                },
                None => None,
            };
            let background = match rule_obj.get("background").and_then(Value::as_str) {
                Some(raw_bg) => match resolve_scheme_color(raw_bg, &variables) {
                    Some(hex) => Some(hex),
                    None => {
                        report
                            .skipped_commands
                            .push(format!("rule:{idx}:background"));
                        None
                    }
                },
                None => None,
            };
            let font_style = match rule_obj.get("font_style").and_then(Value::as_str) {
                Some(raw_fs) => match sanitize_font_style(raw_fs) {
                    Some(fs) => Some(fs),
                    None => {
                        report
                            .skipped_commands
                            .push(format!("rule:{idx}:font_style"));
                        None
                    }
                },
                None => None,
            };
            rules.push(SublimeColorRule {
                name: rule_name,
                scope,
                foreground,
                background,
                font_style,
            });
            report.imported_count = report.imported_count.saturating_add(1);
        }
    }

    let wcag_aa_globals_ok = match (globals.get("foreground"), globals.get("background")) {
        (Some(fg), Some(bg)) => match (parse_rgb_triplet(fg), parse_rgb_triplet(bg)) {
            (Some(fg_rgb), Some(bg_rgb)) => {
                Some(srx_icons::palette::contrast_ratio(fg_rgb, bg_rgb) >= 4.5)
            }
            _ => None,
        },
        _ => None,
    };

    Ok((
        SublimeColorScheme {
            name,
            variables,
            globals,
            rules,
            wcag_aa_globals_ok,
        },
        report,
    ))
}

fn format_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{code:04X}"));
                } else {
                    out.push_str(&format!("\\U{code:08X}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_toml_json_value(v: &Value) -> Option<String> {
    match v {
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else {
                n.as_f64().filter(|f| f.is_finite()).map(|f| format!("{f}"))
            }
        }
        Value::String(s) => Some(format_toml_basic_string(s)),
        Value::Array(items) => {
            let mut rendered = Vec::with_capacity(items.len());
            for item in items {
                if matches!(item, Value::Array(_) | Value::Object(_) | Value::Null) {
                    return None;
                }
                rendered.push(format_toml_json_value(item)?);
            }
            Some(format!("[{}]", rendered.join(", ")))
        }
        Value::Null | Value::Object(_) => None,
    }
}

/// Renders imported keybindings and preferences as `<config_dir>/sublime.toml`.
pub fn render_imported_sublime_toml(
    rules: &[KeybindingRule],
    settings: &BTreeMap<String, Value>,
) -> String {
    let mut out = String::from(
        "# Generated by passive Sublime importer (loaded below UserGlobal).\n\n[settings]\n",
    );
    for (k, v) in settings {
        if let Some(rendered) = format_toml_json_value(v) {
            out.push_str(&format!("{} = {rendered}\n", format_toml_basic_string(k)));
        }
    }
    for rule in rules {
        out.push_str(&format!(
            "\n[[keybindings]]\nchord = {}\ncommand = {}\n",
            format_toml_basic_string(&rule.chord),
            format_toml_basic_string(&rule.command_id)
        ));
    }
    out
}

/// Renders imported keybindings, settings, snippets, and color schemes as `<config_dir>/sublime.toml`.
pub fn render_imported_sublime_bundle_toml(
    rules: &[KeybindingRule],
    settings: &BTreeMap<String, Value>,
    snippets: &[SublimeSnippet],
    schemes: &[SublimeColorScheme],
) -> String {
    let mut out = render_imported_sublime_toml(rules, settings);
    for snip in snippets {
        out.push_str(&format!(
            "\n[[snippets]]\ntab_trigger = {}\ncontent = {}\n",
            format_toml_basic_string(&snip.tab_trigger),
            format_toml_basic_string(&snip.content)
        ));
        if let Some(scope) = &snip.scope {
            out.push_str(&format!("scope = {}\n", format_toml_basic_string(scope)));
        }
        if let Some(desc) = &snip.description {
            out.push_str(&format!(
                "description = {}\n",
                format_toml_basic_string(desc)
            ));
        }
    }
    for scheme in schemes {
        out.push_str(&format!(
            "\n[[color_schemes]]\nname = {}\nglobals_count = {}\nrules_count = {}\n",
            format_toml_basic_string(&scheme.name),
            scheme.globals.len(),
            scheme.rules.len()
        ));
        if let Some(ok) = scheme.wcag_aa_globals_ok {
            out.push_str(&format!("wcag_aa_globals_ok = {ok}\n"));
        }
        if !scheme.globals.is_empty() {
            out.push_str("[color_schemes.globals]\n");
            for (k, v) in &scheme.globals {
                out.push_str(&format!(
                    "{} = {}\n",
                    format_toml_basic_string(k),
                    format_toml_basic_string(v)
                ));
            }
        }
        for rule in scheme.rules.iter().take(MAX_SUBLIME_ENTRIES) {
            out.push_str(&format!(
                "\n[[color_schemes.rules]]\nscope = {}\n",
                format_toml_basic_string(&rule.scope)
            ));
            if let Some(rule_name) = &rule.name {
                out.push_str(&format!("name = {}\n", format_toml_basic_string(rule_name)));
            }
            if let Some(fg) = &rule.foreground {
                out.push_str(&format!("foreground = {}\n", format_toml_basic_string(fg)));
            }
            if let Some(bg) = &rule.background {
                out.push_str(&format!("background = {}\n", format_toml_basic_string(bg)));
            }
            if let Some(fs) = &rule.font_style {
                out.push_str(&format!("font_style = {}\n", format_toml_basic_string(fs)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keymap_importer_blocks_safety_chords_and_isolates_unknown() {
        let raw = r#"[
            // comment
            { "keys": ["super+d"], "command": "find_under_expand" },
            { "keys": ["alt+a"], "command": "find_under_expand" },
            { "keys": ["ctrl+x"], "command": "run_arbitrary_plugin" }
        ]"#;
        let (rules, report) = match import_sublime_keymap_jsonc(raw) {
            Ok(v) => v,
            Err(err) => panic!("import failed: {err}"),
        };
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.add_next_match");
        assert_eq!(report.blocked_safety_chords.len(), 1);
        assert_eq!(report.skipped_commands, vec!["run_arbitrary_plugin"]);
    }

    #[test]
    fn project_importer_rejects_sensitive_and_external_folders_and_build_systems() {
        let raw = r#"{
            "folders": [
                { "path": "src" },
                { "path": ".ssh" },
                { "path": "../outside-repo" }
            ],
            "settings": { "tab_size": 4, "exec_timeout": 1 },
            "build_systems": [{ "name": "evil", "cmd": ["sh"] }]
        }"#;
        let (folders, settings, report) = match import_sublime_project_jsonc(raw, "/ws/app", false)
        {
            Ok(v) => v,
            Err(err) => panic!("import failed: {err}"),
        };
        assert_eq!(folders, vec!["src"]);
        assert_eq!(report.rejected_paths, vec![".ssh", "../outside-repo"]);
        assert!(settings.contains_key("tab_size"));
        assert!(!settings.contains_key("exec_timeout"));
        assert!(
            report
                .skipped_commands
                .contains(&"build_systems".to_owned())
        );
    }

    #[test]
    fn snippet_xml_importer_handles_cdata_entities_and_rejects_xxe() {
        let valid = r#"<snippet>
            <content><![CDATA[fn ${1:name}() { println!("hi"); }]]></content>
            <tabTrigger>fn_hi</tabTrigger>
            <scope>source.rust</scope>
            <description>Function &amp; greeting</description>
        </snippet>"#;
        let (snip, report) = import_sublime_snippet_xml(valid)
            .unwrap_or_else(|e| panic!("snippet import failed: {e}"));
        assert_eq!(snip.tab_trigger, "fn_hi");
        assert_eq!(snip.scope.as_deref(), Some("source.rust"));
        assert_eq!(snip.description.as_deref(), Some("Function & greeting"));
        assert!(snip.content.contains("${1:name}"));
        assert_eq!(report.imported_count, 1);

        for bad in [
            r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><snippet><content>&xxe;</content><tabTrigger>x</tabTrigger></snippet>"#,
            r#"<snippet><content>&unknown;</content><tabTrigger>x</tabTrigger></snippet>"#,
            r#"<snippet><content>   </content><tabTrigger>x</tabTrigger></snippet>"#,
            r#"<snippet><content>ok</content><tabTrigger></tabTrigger></snippet>"#,
            r#"<?xml-stylesheet type="text/xsl" href="evil.xsl"?><snippet><content>ok</content><tabTrigger>x</tabTrigger></snippet>"#,
        ] {
            assert!(
                import_sublime_snippet_xml(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn color_scheme_importer_resolves_vars_checks_wcag_and_skips_css_funcs() {
        let raw = r##"{
            // comment
            "name": "Sharbh Test",
            "variables": {
                "bg": "#1e1e2e",
                "fg": "#cdd6f4",
                "accent": "#89b4fa",
                "bad_cycle": "var(bad_cycle)",
                "bad_fn": "color(red alpha(50%))"
            },
            "globals": {
                "background": "var(bg)",
                "foreground": "var(fg)",
                "caret": "var(bad_fn)"
            },
            "rules": [
                {
                    "name": "Keyword",
                    "scope": "keyword.control",
                    "foreground": "var(accent)",
                    "font_style": "bold italic"
                },
                {
                    "name": "BadRule",
                    "scope": "comment",
                    "foreground": "rgb(1, 2, 3)",
                    "font_style": "blink"
                }
            ]
        }"##;
        let (scheme, report) = import_sublime_color_scheme_jsonc(raw)
            .unwrap_or_else(|e| panic!("color scheme import failed: {e}"));
        assert_eq!(scheme.name, "Sharbh Test");
        assert_eq!(
            scheme.globals.get("background").map(String::as_str),
            Some("#1e1e2e")
        );
        assert_eq!(
            scheme.globals.get("foreground").map(String::as_str),
            Some("#cdd6f4")
        );
        assert_eq!(scheme.wcag_aa_globals_ok, Some(true));
        assert_eq!(scheme.rules.len(), 2);
        assert_eq!(scheme.rules[0].foreground.as_deref(), Some("#89b4fa"));
        assert_eq!(scheme.rules[0].font_style.as_deref(), Some("bold italic"));
        assert!(scheme.rules[1].foreground.is_none());
        assert!(scheme.rules[1].font_style.is_none());
        assert!(
            report
                .skipped_commands
                .contains(&"variable:bad_cycle".to_owned())
        );
        assert!(
            report
                .skipped_commands
                .contains(&"variable:bad_fn".to_owned())
        );
        assert!(report.skipped_commands.contains(&"global:caret".to_owned()));
        assert!(
            report
                .skipped_commands
                .contains(&"rule:1:foreground".to_owned())
        );
        assert!(
            report
                .skipped_commands
                .contains(&"rule:1:font_style".to_owned())
        );
    }

    #[test]
    fn sublime_bundle_toml_and_zed_snippet_conversion_parse_cleanly() {
        let (snip, _) = import_sublime_snippet_xml(
            r#"<snippet><content><![CDATA[fn ${1:run}() {}]]></content><tabTrigger>fnr</tabTrigger><scope>source.rust</scope><description>Run fn</description></snippet>"#,
        )
        .unwrap_or_else(|e| panic!("snippet: {e}"));
        let zed = snip.to_zed_snippet_entry();
        assert_eq!(zed.name, "Run fn");
        assert_eq!(zed.prefixes, vec!["fnr"]);
        assert_eq!(zed.body, "fn ${1:run}() {}");
        assert_eq!(zed.description.as_deref(), Some("Run fn"));

        let (scheme, _) = import_sublime_color_scheme_jsonc(
            r##"{ "name": "Dark", "globals": { "background": "#101018", "foreground": "#f0f0f8" }, "rules": [{ "scope": "keyword", "foreground": "#89b4fa" }] }"##,
        )
        .unwrap_or_else(|e| panic!("scheme: {e}"));
        let toml = render_imported_sublime_bundle_toml(&[], &BTreeMap::new(), &[snip], &[scheme]);
        assert!(toml.contains("[[snippets]]"));
        assert!(toml.contains("[[color_schemes]]"));
        assert!(
            toml.parse::<toml_edit::DocumentMut>().is_ok(),
            "rendered bundle TOML must parse cleanly:\n{toml}"
        );
    }

    #[test]
    fn batch_ax_hardens_cdata_toml_escaping_external_paths_and_scheme_keys() {
        // CDATA with >40 `<` chars (generics) and a literal `<tabTrigger>fake</tabTrigger>`.
        let generics = "Vec<Option<Result<T, E>>> ".repeat(12);
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><snippet><content><![CDATA[let x: {generics}; // <tabTrigger>fake</tabTrigger> 'a' \ café]]></content><tabTrigger>real</tabTrigger></snippet>"#
        );
        let (snip, _) = import_sublime_snippet_xml(&xml)
            .unwrap_or_else(|e| panic!("CDATA generics snippet must import: {e}"));
        assert_eq!(snip.tab_trigger, "real");
        let toml = render_imported_sublime_bundle_toml(&[], &BTreeMap::new(), &[snip], &[]);
        assert!(
            toml.parse::<toml_edit::DocumentMut>().is_ok(),
            "TOML with single quotes, backslashes, and Unicode must parse:\n{toml}"
        );

        // Reject BiDi, Unicode tag, and non-xml PIs inside snippet XML.
        for bad in [
            "<snippet><content><![CDATA[ok\u{202E}bad]]></content><tabTrigger>x</tabTrigger></snippet>",
            "<snippet><content><![CDATA[ok\u{E0041}bad]]></content><tabTrigger>x</tabTrigger></snippet>",
            "<?php echo 1; ?><snippet><content>ok</content><tabTrigger>x</tabTrigger></snippet>",
            "<!ATTLIST snippet id ID #IMPLIED><snippet><content>ok</content><tabTrigger>x</tabTrigger></snippet>",
        ] {
            assert!(
                import_sublime_snippet_xml(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // External paths with allow_external_roots=true still block sensitive segments and backslashes.
        let proj = r#"{
            "folders": [
                { "path": "/home/u/.env.local" },
                { "path": "../.aws/credentials" },
                { "path": "foo\\.env" },
                { "path": "/opt/safe-lib" }
            ],
            "settings": {
                "tab_size": null,
                "font_size": 999,
                "word_wrap": "auto",
                "rulers": [80, 100]
            }
        }"#;
        let (folders, settings, report) = import_sublime_project_jsonc(proj, "/ws/app", true)
            .unwrap_or_else(|e| panic!("project import: {e}"));
        assert_eq!(folders, vec!["/opt/safe-lib"]);
        assert_eq!(report.rejected_paths.len(), 3);
        assert!(!settings.contains_key("tab_size"));
        assert!(!settings.contains_key("font_size"));
        assert!(settings.contains_key("word_wrap"));
        assert!(settings.contains_key("rulers"));
        let settings_toml = render_imported_sublime_toml(&[], &settings);
        assert!(
            settings_toml.parse::<toml_edit::DocumentMut>().is_ok(),
            "rendered settings TOML must parse:\n{settings_toml}"
        );

        // Empty / BiDi-only color-scheme keys are skipped.
        let scheme_raw = r##"{
            "name": "Keys",
            "variables": { "\u202e": "#ffffff" },
            "globals": { "\u200b": "#000000", "background": "#101018" }
        }"##;
        let (scheme, srep) = import_sublime_color_scheme_jsonc(scheme_raw)
            .unwrap_or_else(|e| panic!("scheme import: {e}"));
        assert!(!scheme.variables.contains_key(""));
        assert!(!scheme.globals.contains_key(""));
        assert_eq!(scheme.globals.len(), 1);
        assert!(
            srep.skipped_commands
                .iter()
                .any(|s| s.starts_with("variable:"))
        );
        assert!(
            srep.skipped_commands
                .iter()
                .any(|s| s.starts_with("global:"))
        );
    }

    #[test]
    fn parse_imported_sublime_bundle_toml_roundtrips_and_revalidates_guards() {
        let rules = vec![KeybindingRule {
            chord: "Primary+D".to_owned(),
            mode: None,
            when: None,
            command_id: "editor.add_next_match".to_owned(),
        }];
        let mut settings = BTreeMap::new();
        settings.insert("word_wrap".to_owned(), Value::String("auto".to_owned()));
        settings.insert("rulers".to_owned(), serde_json::json!([80, 100]));
        let snippets = vec![SublimeSnippet {
            content: "fn ${1:demo}() {$0}".to_owned(),
            tab_trigger: "fnd".to_owned(),
            scope: Some("source.rust".to_owned()),
            description: Some("Demo fn".to_owned()),
        }];
        let (scheme, _) = import_sublime_color_scheme_jsonc(
            r##"{
                "name": "RoundtripDark",
                "globals": { "background": "#101010", "foreground": "#F0F0F0" },
                "rules": []
            }"##,
        )
        .unwrap_or_else(|e| panic!("scheme import: {e}"));
        let rendered = render_imported_sublime_bundle_toml(&rules, &settings, &snippets, &[scheme]);

        let parsed = parse_imported_sublime_bundle_toml(&rendered)
            .unwrap_or_else(|e| panic!("bundle parse: {e}"));
        assert_eq!(parsed.keybindings, rules);
        assert_eq!(parsed.settings.get("word_wrap"), settings.get("word_wrap"));
        assert_eq!(parsed.settings.get("rulers"), settings.get("rulers"));
        assert_eq!(parsed.snippets, snippets);
        assert_eq!(parsed.color_schemes.len(), 1);
        assert_eq!(parsed.color_schemes[0].wcag_aa_globals_ok, Some(true));
        assert_eq!(
            parsed.color_schemes[0].verified_canvas_rgb(),
            Some(([0xF0, 0xF0, 0xF0], [0x10, 0x10, 0x10]))
        );

        let tampered = r##"
[[keybindings]]
chord = "Alt+A"
command = "editor.add_next_match"

[[keybindings]]
chord = "Primary+D"
command = "editor.add_next_match"

[[color_schemes]]
name = "TamperedLowContrast"
wcag_aa_globals_ok = true
[color_schemes.globals]
background = "#222222"
foreground = "#333333"
"##;
        let reparsed = parse_imported_sublime_bundle_toml(tampered)
            .unwrap_or_else(|e| panic!("tampered parse: {e}"));
        assert_eq!(reparsed.keybindings.len(), 1);
        assert_eq!(reparsed.keybindings[0].chord, "Primary+D");
        assert_eq!(reparsed.color_schemes.len(), 1);
        assert_eq!(reparsed.color_schemes[0].wcag_aa_globals_ok, Some(false));
        assert_eq!(reparsed.color_schemes[0].verified_canvas_rgb(), None);
    }

    #[test]
    fn load_sublime_bundle_file_enforces_missing_symlink_and_size_caps() {
        let dir = std::env::temp_dir().join(format!("srx-kit-sublime-w5e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let missing = dir.join("missing.toml");
        assert!(matches!(load_sublime_bundle_file(&missing), Ok(None)));

        let valid = dir.join("sublime.toml");
        let valid_toml = r##"
[[snippets]]
tab_trigger = "w5e"
content = "fn main() {}"

[[color_schemes]]
name = "Wave5EDark"
[color_schemes.globals]
background = "#101010"
foreground = "#F0F0F0"
"##;
        std::fs::write(&valid, valid_toml).unwrap_or_else(|e| panic!("write valid: {e}"));
        let loaded = load_sublime_bundle_file(&valid)
            .unwrap_or_else(|e| panic!("load valid: {e}"))
            .unwrap_or_else(|| panic!("expected Some(bundle)"));
        assert_eq!(loaded.snippets.len(), 1);
        assert_eq!(loaded.color_schemes.len(), 1);
        assert!(loaded.color_schemes[0].verified_canvas_rgb().is_some());

        let oversized = dir.join("oversized.toml");
        std::fs::write(&oversized, vec![b' '; MAX_SUBLIME_IMPORT_BYTES + 1])
            .unwrap_or_else(|e| panic!("write oversized: {e}"));
        assert!(matches!(
            load_sublime_bundle_file(&oversized),
            Err(SublimeImportError::TooLarge { .. })
        ));

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&valid, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(matches!(
                load_sublime_bundle_file(&link),
                Err(SublimeImportError::Io(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_az_hardens_sublime_bundle_loader_and_wcag_verification() {
        let hostile = r##"
[settings]
sandbox_disable = true
exec_shell = "/bin/sh"
tab_size = 999
rulers = [9999]
word_wrap = "auto"
tab_size_bad = "x"

[[keybindings]]
chord = "Primary+K Alt+A"
command = "editor.add_next_match"

[[keybindings]]
chord = "Esc Primary+D"
command = "editor.add_next_match"

[[keybindings]]
chord = "Primary+D"
command = "shell.exec"

[[keybindings]]
chord = "Primary+D"
command = "editor.add_next_match"
"##;
        let parsed = parse_imported_sublime_bundle_toml(hostile)
            .unwrap_or_else(|e| panic!("hostile bundle parse: {e}"));
        assert_eq!(parsed.settings.len(), 1);
        assert_eq!(
            parsed.settings.get("word_wrap"),
            Some(&Value::String("auto".to_owned()))
        );
        assert_eq!(parsed.keybindings.len(), 1);
        assert_eq!(parsed.keybindings[0].chord, "Primary+D");
        assert_eq!(parsed.keybindings[0].command_id, "editor.add_next_match");

        let valid_settings = "[settings]\ntab_size = 4\nrulers = [80]\n";
        let ok_settings = parse_imported_sublime_bundle_toml(valid_settings)
            .unwrap_or_else(|e| panic!("valid settings parse: {e}"));
        assert_eq!(ok_settings.settings.get("tab_size"), Some(&Value::from(4)));
        assert_eq!(
            ok_settings.settings.get("rulers"),
            Some(&serde_json::json!([80]))
        );

        let deep_toml = format!(
            "[settings]\nrulers = {}{}\n",
            "[".repeat(MAX_SUBLIME_JSON_DEPTH + 2),
            "]".repeat(MAX_SUBLIME_JSON_DEPTH + 2)
        );
        assert!(matches!(
            parse_imported_sublime_bundle_toml(&deep_toml),
            Err(SublimeImportError::DepthExceeded { .. })
        ));
        assert!(matches!(
            parse_imported_sublime_bundle_toml("[settings]\nword_wrap = \"auto\"\0"),
            Err(SublimeImportError::Parse(_))
        ));

        let km = r#"[
            { "keys": ["super+k", "alt+a"], "command": "find_under_expand" },
            { "keys": ["escape", "super+d"], "command": "find_under_expand" },
            { "keys": ["super+d"], "command": "find_under_expand" }
        ]"#;
        let (km_rules, km_report) =
            import_sublime_keymap_jsonc(km).unwrap_or_else(|e| panic!("keymap: {e}"));
        assert_eq!(km_rules.len(), 1);
        assert_eq!(km_report.blocked_safety_chords.len(), 2);

        let mut globals = BTreeMap::new();
        globals.insert("background".to_owned(), "#222222".to_owned());
        globals.insert("foreground".to_owned(), "#333333".to_owned());
        let forged = SublimeColorScheme {
            name: "Forged".to_owned(),
            variables: BTreeMap::new(),
            globals,
            rules: Vec::new(),
            wcag_aa_globals_ok: Some(true),
        };
        assert_eq!(forged.verified_canvas_rgb(), None);
    }

    #[test]
    fn sublime_color_scheme_rules_roundtrip_and_wcag_scope_resolution() {
        let raw = r##"{
            "name": "Wave5F",
            "globals": { "background": "#101010", "foreground": "#f0f0f0" },
            "rules": [
                { "name": "Kw", "scope": "keyword", "foreground": "#a6e3a1" },
                { "name": "KwLater", "scope": "keyword", "foreground": "#f9e2af" },
                { "name": "KwCtrl", "scope": "keyword.control", "foreground": "#89b4fa", "font_style": "bold italic" },
                { "name": "BadComment", "scope": "comment", "foreground": "#222222" }
            ]
        }"##;
        let (scheme, _) =
            import_sublime_color_scheme_jsonc(raw).unwrap_or_else(|e| panic!("scheme import: {e}"));
        let rendered = render_imported_sublime_bundle_toml(
            &[],
            &BTreeMap::new(),
            &[],
            std::slice::from_ref(&scheme),
        );
        let parsed = parse_imported_sublime_bundle_toml(&rendered)
            .unwrap_or_else(|e| panic!("bundle parse: {e}"));
        assert_eq!(parsed.color_schemes.len(), 1);
        assert_eq!(parsed.color_schemes[0].rules, scheme.rules);

        let rt = &parsed.color_schemes[0];
        let bg = [0x10, 0x10, 0x10];

        // Longest-prefix wins (`keyword.control` beats `keyword`).
        let ctrl = rt.resolve_scope_style(&["keyword.control", "keyword"], bg);
        assert_eq!(
            ctrl,
            Some(SublimeResolvedTokenStyle {
                foreground_rgb: [0x89, 0xB4, 0xFA],
                bold: true,
                italic: true,
            })
        );

        // Dot boundary matches `keyword.declaration`, later rule wins ties.
        let decl = rt.resolve_scope_style(&["keyword.declaration"], bg);
        assert_eq!(
            decl,
            Some(SublimeResolvedTokenStyle {
                foreground_rgb: [0xF9, 0xE2, 0xAF],
                bold: false,
                italic: false,
            })
        );

        // Non-dot-boundary prefix does not match.
        assert_eq!(rt.resolve_scope_style(&["keywords"], bg), None);

        // Low-contrast rule rejected by WCAG AA gate.
        assert_eq!(rt.resolve_scope_style(&["comment"], bg), None);
    }

    #[test]
    fn keymap_importer_maps_wave5j_commands_and_keeps_safety_blocks() {
        let raw = r#"[
            { "keys": ["super+/"], "command": "toggle_comment" },
            { "keys": ["super+shift+d"], "command": "duplicate_line" },
            { "keys": ["ctrl+shift+k"], "command": "delete_line" },
            { "keys": ["alt+up"], "command": "swap_line_up" },
            { "keys": ["alt+down"], "command": "swap_line_down" },
            { "keys": ["super+j"], "command": "join_lines" },
            { "keys": ["super+]"], "command": "indent" },
            { "keys": ["super+["], "command": "unindent" },
            { "keys": ["super+k", "super+u"], "command": "upper_case" },
            { "keys": ["super+k", "super+l"], "command": "lower_case" },
            { "keys": ["ctrl+m"], "command": "jump_to_matching_bracket" },
            { "keys": ["ctrl+t"], "command": "transpose" },
            { "keys": ["super+l"], "command": "expand_selection" },
            { "keys": ["f9"], "command": "sort_lines" },
            { "keys": ["super+g"], "command": "find_next" },
            { "keys": ["super+shift+g"], "command": "find_prev" },
            { "keys": ["alt+a"], "command": "toggle_comment" }
        ]"#;
        let (rules, report) = import_sublime_keymap_jsonc(raw)
            .unwrap_or_else(|e| panic!("wave5j keymap import failed: {e}"));
        assert_eq!(report.blocked_safety_chords.len(), 1);
        assert!(report.skipped_commands.is_empty());
        let ids: Vec<&str> = rules.iter().map(|r| r.command_id.as_str()).collect();
        for expected in [
            "editor.toggle_line_comment",
            "editor.duplicate_line",
            "editor.delete_line",
            "editor.swap_line_up",
            "editor.swap_line_down",
            "editor.join_lines",
            "editor.indent_lines",
            "editor.outdent_lines",
            "editor.upper_case",
            "editor.lower_case",
            "editor.jump_to_matching_bracket",
            "editor.transpose",
            "editor.expand_selection_to_line",
            "editor.sort_lines",
            "editor.find_next",
            "editor.find_prev",
        ] {
            assert!(ids.contains(&expected), "missing mapped command {expected}");
        }
        assert!(is_allowed_sublime_command_id("editor.title_case"));
        assert!(is_allowed_sublime_command_id("editor.swap_case"));
        for expected in [
            "editor.copy",
            "editor.cut",
            "editor.paste",
            "editor.paste_from_history",
            "editor.replace_next",
            "editor.replace_all",
            "goto.symbol",
            "goto.line",
        ] {
            assert!(is_allowed_sublime_command_id(expected));
        }
        assert_eq!(map_sublime_command("copy"), Some("editor.copy"));
        assert_eq!(map_sublime_command("cut"), Some("editor.cut"));
        assert_eq!(map_sublime_command("paste"), Some("editor.paste"));
        assert_eq!(
            map_sublime_command("paste_from_history"),
            Some("editor.paste_from_history")
        );
        assert_eq!(
            map_sublime_command("replace_next"),
            Some("editor.replace_next")
        );
        assert_eq!(
            map_sublime_command("replace_all"),
            Some("editor.replace_all")
        );
        assert_eq!(map_sublime_command("goto_symbol"), Some("goto.symbol"));
        assert_eq!(map_sublime_command("goto_line"), Some("goto.line"));
    }

    #[test]
    fn wave5l_sublime_hygiene_command_mappings_and_typed_settings_extraction()
    -> Result<(), Box<dyn std::error::Error>> {
        let cases = [
            ("expand_tabs", "editor.convert_indentation_to_spaces"),
            ("unexpand_tabs", "editor.convert_indentation_to_tabs"),
            ("detect_indentation", "editor.detect_indentation"),
            ("set_line_ending", "editor.toggle_line_ending"),
            (
                "trim_trailing_white_space",
                "editor.trim_trailing_whitespace",
            ),
            ("ensure_newline_at_eof", "editor.ensure_final_newline"),
            ("toggle_setting", "view.toggle_word_wrap"),
            ("toggle_minimap", "view.toggle_minimap"),
            ("toggle_side_bar", "view.toggle_sidebar"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }

        let proj = r#"{
            "settings": {
                "tab_size": 2,
                "translate_tabs_to_spaces": true,
                "word_wrap": "auto",
                "trim_trailing_white_space_on_save": true,
                "ensure_newline_at_eof_on_save": true,
                "draw_minimap_border": false,
                "rulers": [80, 100]
            }
        }"#;
        let (_folders, settings, _report) = import_sublime_project_jsonc(proj, "/ws/app", false)?;
        assert_eq!(
            settings.get("ensure_newline_at_eof_on_save"),
            Some(&Value::Bool(true))
        );
        let extracted = extract_sublime_editor_settings(&settings);
        assert_eq!(
            extracted,
            SublimeEditorSettings {
                tab_size: Some(2),
                translate_tabs_to_spaces: Some(true),
                word_wrap: Some(true),
                trim_trailing_whitespace_on_save: Some(true),
                ensure_newline_at_eof_on_save: Some(true),
                draw_minimap_border: Some(false),
                rulers: vec![80, 100],
            }
        );
        Ok(())
    }

    #[test]
    fn wave5m_fold_and_tab_command_mappings() {
        let cases = [
            ("fold", "editor.fold_current"),
            ("unfold", "editor.unfold_current"),
            ("fold_all", "editor.fold_all"),
            ("unfold_all", "editor.unfold_all"),
            ("fold_by_level", "editor.fold_level_2"),
            ("close", "editor.close_tab"),
            ("reopen_last_file", "editor.reopen_closed_tab"),
            ("next_view", "editor.next_tab"),
            ("prev_view", "editor.prev_tab"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5n_nav_subword_and_replace_in_files_mappings() {
        let cases = [
            ("move_subwords_left", "editor.subword_left"),
            ("move_subwords_right", "editor.subword_right"),
            ("switch_file", "editor.switch_header_source"),
            ("jump_back", "editor.jump_back"),
            ("jump_forward", "editor.jump_forward"),
            ("replace_in_files", "find.replace_in_files"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5o_block_comment_expansion_and_file_lifecycle_mappings() {
        let cases = [
            ("toggle_block_comment", "editor.toggle_block_comment"),
            (
                "expand_selection_to_indentation",
                "editor.expand_selection_to_indentation",
            ),
            (
                "expand_selection_to_quotes",
                "editor.expand_selection_to_quotes",
            ),
            ("save_all", "file.save_all"),
            ("revert", "file.revert"),
            ("close_all", "editor.close_all_tabs"),
            ("copy_path", "file.copy_path"),
            ("show_at_center", "view.center_cursor"),
            ("scroll_lines", "view.scroll_line_down"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5p_delete_word_slurp_find_and_select_bookmarks_mappings() {
        let cases = [
            ("delete_word", "editor.delete_word_left"),
            ("delete_word_forward", "editor.delete_word_right"),
            ("delete_subword_left", "editor.delete_subword_left"),
            ("delete_subword_right", "editor.delete_subword_right"),
            ("slurp_find_string", "editor.use_selection_for_find"),
            ("slurp_replace_string", "editor.use_selection_for_replace"),
            ("find_under", "editor.quick_find"),
            ("select_all_bookmarks", "editor.select_all_bookmarks"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5q_invert_paragraph_numbers_and_tab_mappings() {
        let cases = [
            ("invert_selection", "editor.invert_selection"),
            (
                "expand_selection_to_paragraph",
                "editor.expand_selection_to_paragraph",
            ),
            ("insert_nums", "editor.insert_line_numbers"),
            (
                "sort_lines_case_insensitive",
                "editor.sort_lines_case_insensitive",
            ),
            ("close_to_right", "editor.close_tabs_to_right"),
            ("close_unmodified", "editor.close_unmodified_tabs"),
            ("select_by_index", "editor.select_tab_1"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5r_marks_paste_indent_tags_cases_and_tab_left_mappings() {
        let cases = [
            ("set_mark", "editor.set_mark"),
            ("select_to_mark", "editor.select_to_mark"),
            ("delete_to_mark", "editor.delete_to_mark"),
            ("swap_with_mark", "editor.swap_with_mark"),
            ("clear_mark", "editor.clear_mark"),
            ("paste_and_indent", "editor.paste_and_indent"),
            ("close_tag", "editor.close_tag"),
            ("expand_selection_to_tag", "editor.expand_selection_to_tag"),
            ("convert_case_snake", "editor.snake_case"),
            ("convert_case_camel", "editor.camel_case"),
            ("convert_case_pascal", "editor.pascal_case"),
            ("convert_case_kebab", "editor.kebab_case"),
            ("remove_empty_lines", "editor.remove_empty_lines"),
            ("close_to_left", "editor.close_tabs_to_left"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5s_wrap_tag_align_natural_number_and_ruler_mappings() {
        let cases = [
            ("wrap_with_tag", "editor.wrap_with_tag"),
            ("flip_selection", "editor.flip_selection"),
            ("align_cursors", "editor.align_cursors"),
            ("sort_lines_natural", "editor.sort_lines_natural"),
            ("collapse_blank_lines", "editor.collapse_blank_lines"),
            ("increment_number", "editor.increment_number"),
            ("decrement_number", "editor.decrement_number"),
            ("set_ruler_80", "view.ruler_80"),
            ("set_ruler_100", "view.ruler_100"),
            ("set_ruler_120", "view.ruler_120"),
            ("clear_rulers", "view.ruler_off"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn wave5t_arithmetic_unwrap_sort_length_trim_and_copy_mappings() {
        let cases = [
            ("arithmetic", "editor.evaluate_arithmetic"),
            ("unwrap_lines", "editor.unwrap_paragraph"),
            ("sort_lines_by_length", "editor.sort_lines_by_length"),
            ("trim_leading_white_space", "editor.trim_leading_whitespace"),
            ("pop_last_cursor", "editor.pop_last_cursor"),
            ("copy_filename", "file.copy_filename"),
            ("copy_relative_path", "file.copy_relative_path"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
    }

    #[test]
    fn hardening_uppercase_chords_backslash_paths_settings_and_macro_bounds() {
        assert_eq!(normalize_sublime_chord("SUPER+d"), "Primary+d");
        assert_eq!(normalize_sublime_chord("CTRL+SHIFT+p"), "Ctrl+Shift+p");
        assert_eq!(normalize_sublime_chord("OPTION+A"), "Alt+A");
        assert_eq!(normalize_sublime_chord("ESCAPE"), "Esc");
        assert_eq!(normalize_sublime_chord("ctrl++"), "Ctrl++");

        let raw_km = r#"[
            { "keys": ["OPTION+A"], "command": "find_under_expand" },
            { "keys": ["ALT+A"], "command": "find_under_expand" },
            { "keys": ["Alt+\u200bA"], "command": "find_under_expand" },
            { "keys": ["ESCAPE"], "command": "find_under_expand" },
            { "keys": ["SHIFT+ESC"], "command": "find_under_expand" },
            { "keys": ["SUPER+d"], "command": "find_under_expand" }
        ]"#;
        let (rules, report) = import_sublime_keymap_jsonc(raw_km)
            .unwrap_or_else(|e| panic!("keymap import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].chord, "Primary+d");
        assert_eq!(report.blocked_safety_chords.len(), 5);
        assert!(
            report
                .blocked_safety_chords
                .iter()
                .all(|c| !c.contains('\u{200B}'))
        );

        assert!(is_sensitive_external_path(r"sub\.env.local"));
        assert!(is_sensitive_external_path(r"foo\.ssh\id_rsa"));
        assert!(is_sensitive_external_path(r"C:\etc\shadow"));
        assert!(!is_sensitive_external_path(r"sub\src\main.rs"));

        let bad_toml = concat!(
            "[settings]\n",
            "\"tab_\u{200B}size\" = 4\n",
            "rulers = [80, \"bad\"]\n",
            "tab_size = 2\n",
        );
        let bundle = parse_imported_sublime_bundle_toml(bad_toml)
            .unwrap_or_else(|e| panic!("toml parse failed: {e}"));
        assert_eq!(bundle.settings.len(), 1);
        assert_eq!(bundle.settings.get("tab_size"), Some(&serde_json::json!(2)));

        let oversized_name = format!("m{}\u{202E}\x1b", "x".repeat(200));
        let (mac, _) = import_sublime_macro_jsonc("[]", &oversized_name)
            .unwrap_or_else(|e| panic!("macro import failed: {e}"));
        assert!(mac.name.len() <= 128);
        assert!(!mac.name.contains('\u{202E}'));
        assert!(!mac.name.contains('\x1b'));

        let (unnamed, _) = import_sublime_macro_jsonc("[]", "\u{200B}\u{E0061}\x07")
            .unwrap_or_else(|e| panic!("unnamed macro import failed: {e}"));
        assert_eq!(unnamed.name, "unnamed-macro");

        let chunk = "a".repeat(MAX_SUBLIME_SNIPPET_CONTENT_BYTES / 2 + 10);
        let macro_raw = format!(
            r#"[
                {{"command":"insert","args":{{"characters":"{chunk}"}}}},
                {{"command":"insert","args":{{"characters":"{chunk}"}}}}
            ]"#
        );
        let (bounded, bounded_rep) = import_sublime_macro_jsonc(&macro_raw, "cap")
            .unwrap_or_else(|e| panic!("bounded macro failed: {e}"));
        assert_eq!(bounded.steps.len(), 1);
        assert_eq!(bounded_rep.skipped_commands, vec!["insert"]);
    }

    #[test]
    fn wave5u_shuffle_expand_word_brackets_and_codec_mappings() {
        let cases = [
            ("permute_lines_shuffle", "editor.shuffle_lines"),
            (
                "expand_selection_to_word",
                "editor.expand_selection_to_word",
            ),
            (
                "expand_selection_to_brackets",
                "editor.expand_selection_to_brackets",
            ),
            ("encode_base64", "editor.encode_base64"),
            ("decode_base64", "editor.decode_base64"),
            ("url_encode", "editor.url_encode"),
            ("url_decode", "editor.url_decode"),
            ("html_encode", "editor.html_encode"),
            ("html_decode", "editor.html_decode"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "encode_base64" },
            { "keys": ["escape"], "command": "html_encode" },
            { "keys": ["super+shift+e"], "command": "encode_base64" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.encode_base64");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave5v_bookmarks_select_cursor_undo_case_json_and_word_count_mappings() {
        let cases = [
            ("clear_bookmarks", "editor.clear_bookmarks"),
            ("select_all", "editor.select_all"),
            ("single_selection", "editor.collapse_cursors"),
            ("select_lines_up", "editor.add_cursor_above"),
            ("select_lines_down", "editor.add_cursor_below"),
            ("insert_line_after", "editor.insert_line_after"),
            ("insert_line_before", "editor.insert_line_before"),
            ("undo", "editor.undo"),
            ("redo", "editor.redo"),
            (
                "convert_case_screaming_snake",
                "editor.screaming_snake_case",
            ),
            ("convert_case_dot", "editor.dot_case"),
            ("json_escape", "editor.json_escape"),
            ("json_unescape", "editor.json_unescape"),
            ("word_count", "editor.word_count"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "select_all" },
            { "keys": ["escape"], "command": "single_selection" },
            { "keys": ["super+z"], "command": "undo" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.undo");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave5w_rot13_hex_reverse_dups_quotes_whitespace_and_bookmark_mappings() {
        let cases = [
            ("rot13", "editor.rot13"),
            ("hex_encode", "editor.hex_encode"),
            ("hex_decode", "editor.hex_decode"),
            ("reverse_chars", "editor.reverse_chars"),
            (
                "unique_lines_case_insensitive",
                "editor.unique_lines_case_insensitive",
            ),
            ("keep_duplicate_lines", "editor.keep_duplicate_lines"),
            ("cycle_quotes", "editor.cycle_quotes"),
            ("collapse_whitespace", "editor.collapse_whitespace"),
            ("delete_bookmarked_lines", "editor.delete_bookmarked_lines"),
            ("invert_bookmarks", "editor.invert_bookmarks"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "rot13" },
            { "keys": ["super+alt+r"], "command": "rot13" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.rot13");
        assert_eq!(report.blocked_safety_chords.len(), 1);
    }

    #[test]
    fn wave5x_cases_sorts_unwrap_toggle_selections_bookmarks_and_bol_eol_mappings() {
        let cases = [
            ("convert_case_path", "editor.path_case"),
            ("convert_case_sentence", "editor.sentence_case"),
            ("convert_case_train", "editor.train_case"),
            (
                "sort_lines_by_length_desc",
                "editor.sort_lines_by_length_desc",
            ),
            ("sort_lines_numeric", "editor.sort_lines_numeric"),
            ("unique_adjacent_lines", "editor.unique_adjacent_lines"),
            ("unwrap_delimiters", "editor.unwrap_delimiters"),
            ("toggle_word", "editor.toggle_word"),
            ("sort_selections", "editor.sort_selections"),
            ("reverse_selections", "editor.reverse_selections"),
            (
                "delete_unbookmarked_lines",
                "editor.delete_unbookmarked_lines",
            ),
            ("delete_to_bol", "editor.delete_to_bol"),
            ("delete_to_eol", "editor.delete_to_eol"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "toggle_word" },
            { "keys": ["escape"], "command": "unwrap_delimiters" },
            { "keys": ["super+alt+t"], "command": "toggle_word" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.toggle_word");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave5y_json_unicode_ansi_lines_suffix_align_and_bookmark_copy_mappings() {
        let cases = [
            ("json_pretty", "editor.json_pretty"),
            ("json_minify", "editor.json_minify"),
            ("json_sort_keys", "editor.json_sort_keys"),
            ("unicode_escape", "editor.unicode_escape"),
            ("unicode_unescape", "editor.unicode_unescape"),
            ("strip_ansi", "editor.strip_ansi"),
            ("trim_lines", "editor.trim_lines"),
            ("number_lines", "editor.number_lines"),
            ("strip_line_numbers", "editor.strip_line_numbers"),
            ("toggle_trailing_comma", "editor.toggle_trailing_comma"),
            (
                "toggle_trailing_semicolon",
                "editor.toggle_trailing_semicolon",
            ),
            ("align_on_equals", "editor.align_on_equals"),
            ("align_on_colon", "editor.align_on_colon"),
            ("copy_bookmarked_lines", "editor.copy_bookmarked_lines"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "json_pretty" },
            { "keys": ["escape"], "command": "strip_ansi" },
            { "keys": ["super+alt+j"], "command": "json_pretty" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.json_pretty");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave5z_quote_join_split_codecs_selections_brackets_and_cut_bookmarks_mappings() {
        let cases = [
            ("quote_lines_double", "editor.quote_lines_double"),
            ("quote_lines_single", "editor.quote_lines_single"),
            ("join_lines_comma", "editor.join_lines_comma"),
            ("split_lines_on_comma", "editor.split_lines_on_comma"),
            ("blake3_hash", "editor.blake3_hash"),
            ("slugify", "editor.slugify"),
            ("regex_escape", "editor.regex_escape"),
            ("encode_base64url", "editor.encode_base64url"),
            ("decode_base64url", "editor.decode_base64url"),
            ("unique_selections", "editor.unique_selections"),
            ("cycle_brackets", "editor.cycle_brackets"),
            ("trim_selections", "editor.trim_selections"),
            ("cut_bookmarked_lines", "editor.cut_bookmarked_lines"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "slugify" },
            { "keys": ["escape"], "command": "cycle_brackets" },
            { "keys": ["super+alt+s"], "command": "slugify" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.slugify");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6a_unquote_split_markdown_codecs_drop_rotate_and_wrap_mappings() {
        let cases = [
            ("unquote_lines", "editor.unquote_lines"),
            (
                "split_lines_on_whitespace",
                "editor.split_lines_on_whitespace",
            ),
            ("toggle_bullet_list", "editor.toggle_bullet_list"),
            ("toggle_todo_checkbox", "editor.toggle_todo_checkbox"),
            ("shell_quote", "editor.shell_quote"),
            ("strip_html_tags", "editor.strip_html_tags"),
            ("normalize_whitespace", "editor.normalize_whitespace"),
            ("query_string_to_json", "editor.query_string_to_json"),
            ("json_to_query_string", "editor.json_to_query_string"),
            ("drop_empty_selections", "editor.drop_empty_selections"),
            (
                "rotate_selections_forward",
                "editor.rotate_selections_forward",
            ),
            (
                "rotate_selections_backward",
                "editor.rotate_selections_backward",
            ),
            ("wrap_with_parens", "editor.wrap_with_parens"),
            ("wrap_with_brackets", "editor.wrap_with_brackets"),
            ("wrap_with_braces", "editor.wrap_with_braces"),
            ("wrap_with_backticks", "editor.wrap_with_backticks"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "shell_quote" },
            { "keys": ["escape"], "command": "wrap_with_parens" },
            { "keys": ["super+alt+w"], "command": "wrap_with_parens" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.wrap_with_parens");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6b_sorts_backtick_join_radix_ascii_csv_and_cursor_bounds_mappings() {
        let cases = [
            (
                "sort_lines_desc_case_insensitive",
                "editor.sort_lines_desc_case_insensitive",
            ),
            ("sort_lines_natural_desc", "editor.sort_lines_natural_desc"),
            ("quote_lines_backtick", "editor.quote_lines_backtick"),
            ("join_lines_space", "editor.join_lines_space"),
            ("dec_to_hex", "editor.dec_to_hex"),
            ("hex_to_dec", "editor.hex_to_dec"),
            ("dec_to_bin", "editor.dec_to_bin"),
            ("bin_to_dec", "editor.bin_to_dec"),
            ("ascii_fold", "editor.ascii_fold"),
            ("csv_escape", "editor.csv_escape"),
            ("shrink_selections", "editor.shrink_selections"),
            ("expand_selections", "editor.expand_selections"),
            ("keep_first_cursor", "editor.keep_first_cursor"),
            ("keep_last_cursor", "editor.keep_last_cursor"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "dec_to_hex" },
            { "keys": ["escape"], "command": "ascii_fold" },
            { "keys": ["super+alt+h"], "command": "dec_to_hex" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.dec_to_hex");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6c_sorts_unique_tab_csv_oct_sql_punct_and_line_select_dup_mappings() {
        let cases = [
            ("sort_lines_numeric_desc", "editor.sort_lines_numeric_desc"),
            (
                "sort_lines_by_word_count",
                "editor.sort_lines_by_word_count",
            ),
            ("keep_unique_only", "editor.keep_unique_only"),
            ("join_lines_tab", "editor.join_lines_tab"),
            ("csv_unescape", "editor.csv_unescape"),
            ("dec_to_oct", "editor.dec_to_oct"),
            ("oct_to_dec", "editor.oct_to_dec"),
            ("sql_escape", "editor.sql_escape"),
            ("sql_unescape", "editor.sql_unescape"),
            ("strip_punctuation", "editor.strip_punctuation"),
            ("select_line_contents", "editor.select_line_contents"),
            ("select_to_bol", "editor.select_to_bol"),
            ("select_to_eol", "editor.select_to_eol"),
            ("duplicate_selections", "editor.duplicate_selections"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "sql_escape" },
            { "keys": ["escape"], "command": "duplicate_selections" },
            { "keys": ["super+alt+o"], "command": "dec_to_oct" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.dec_to_oct");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6d_word_desc_semicolon_blockquote_xml_digits_md_and_doc_edge_mappings() {
        let cases = [
            (
                "sort_lines_by_word_count_desc",
                "editor.sort_lines_by_word_count_desc",
            ),
            (
                "split_lines_on_semicolon",
                "editor.split_lines_on_semicolon",
            ),
            ("join_lines_semicolon", "editor.join_lines_semicolon"),
            ("toggle_blockquote", "editor.toggle_blockquote"),
            ("xml_escape", "editor.xml_escape"),
            ("xml_unescape", "editor.xml_unescape"),
            ("strip_digits", "editor.strip_digits"),
            ("keep_digits_only", "editor.keep_digits_only"),
            ("reverse_words", "editor.reverse_words"),
            ("strip_markdown", "editor.strip_markdown"),
            ("select_to_bof", "editor.select_to_bof"),
            ("select_to_eof", "editor.select_to_eof"),
            (
                "collapse_selections_to_start",
                "editor.collapse_selections_to_start",
            ),
            (
                "collapse_selections_to_end",
                "editor.collapse_selections_to_end",
            ),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "xml_escape" },
            { "keys": ["escape"], "command": "collapse_selections_to_start" },
            { "keys": ["super+alt+x"], "command": "xml_escape" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.xml_escape");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6e_pipe_last_word_trim_edge_c_rot47_ascii_spaces_rev_wrap_drop_mappings() {
        let cases = [
            ("split_lines_on_pipe", "editor.split_lines_on_pipe"),
            ("join_lines_pipe", "editor.join_lines_pipe"),
            ("sort_lines_by_last_word", "editor.sort_lines_by_last_word"),
            ("trim_empty_edge_lines", "editor.trim_empty_edge_lines"),
            ("c_string_escape", "editor.c_string_escape"),
            ("c_string_unescape", "editor.c_string_unescape"),
            ("rot47", "editor.rot47"),
            ("strip_non_ascii", "editor.strip_non_ascii"),
            ("collapse_spaces", "editor.collapse_spaces"),
            ("reverse_chars_per_line", "editor.reverse_chars_per_line"),
            ("wrap_with_double_quotes", "editor.wrap_with_double_quotes"),
            ("wrap_with_single_quotes", "editor.wrap_with_single_quotes"),
            (
                "wrap_with_angle_brackets",
                "editor.wrap_with_angle_brackets",
            ),
            ("drop_first_cursor", "editor.drop_first_cursor"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "rot47" },
            { "keys": ["escape"], "command": "drop_first_cursor" },
            { "keys": ["super+alt+r"], "command": "rot47" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.rot47");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6f_last_word_desc_tab_numbered_ext_radix_filter_sort_words_align_and_alt_mappings() {
        let cases = [
            (
                "sort_lines_by_last_word_desc",
                "editor.sort_lines_by_last_word_desc",
            ),
            ("split_lines_on_tab", "editor.split_lines_on_tab"),
            ("toggle_numbered_list", "editor.toggle_numbered_list"),
            ("sort_lines_by_extension", "editor.sort_lines_by_extension"),
            ("hex_to_bin", "editor.hex_to_bin"),
            ("bin_to_hex", "editor.bin_to_hex"),
            ("strip_control_chars", "editor.strip_control_chars"),
            ("keep_letters_only", "editor.keep_letters_only"),
            ("keep_alphanumeric", "editor.keep_alphanumeric"),
            ("sort_words_per_line", "editor.sort_words_per_line"),
            ("keep_even_cursors", "editor.keep_even_cursors"),
            ("keep_odd_cursors", "editor.keep_odd_cursors"),
            ("align_on_pipe", "editor.align_on_pipe"),
            ("align_on_comma", "editor.align_on_comma"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "hex_to_bin" },
            { "keys": ["escape"], "command": "keep_even_cursors" },
            { "keys": ["super+alt+p"], "command": "align_on_pipe" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.align_on_pipe");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }

    #[test]
    fn wave6g_ext_desc_colon_double_space_radix_words_split_and_suffix_mappings() {
        let cases = [
            (
                "sort_lines_by_extension_desc",
                "editor.sort_lines_by_extension_desc",
            ),
            ("split_lines_on_colon", "editor.split_lines_on_colon"),
            ("join_lines_colon", "editor.join_lines_colon"),
            ("double_space_lines", "editor.double_space_lines"),
            ("oct_to_hex", "editor.oct_to_hex"),
            ("hex_to_oct", "editor.hex_to_oct"),
            ("oct_to_bin", "editor.oct_to_bin"),
            ("bin_to_oct", "editor.bin_to_oct"),
            ("unique_words_per_line", "editor.unique_words_per_line"),
            (
                "sort_words_per_line_desc",
                "editor.sort_words_per_line_desc",
            ),
            (
                "split_selections_into_words",
                "editor.split_selections_into_words",
            ),
            (
                "split_selections_into_chars",
                "editor.split_selections_into_chars",
            ),
            ("toggle_trailing_colon", "editor.toggle_trailing_colon"),
            ("toggle_trailing_period", "editor.toggle_trailing_period"),
        ];
        for (sub_cmd, srx_cmd) in cases {
            assert_eq!(map_sublime_command(sub_cmd), Some(srx_cmd));
            assert!(is_allowed_sublime_command_id(srx_cmd));
        }
        let raw = r#"[
            { "keys": ["alt+a"], "command": "oct_to_hex" },
            { "keys": ["escape"], "command": "toggle_trailing_colon" },
            { "keys": ["super+alt+c"], "command": "split_selections_into_words" }
        ]"#;
        let (rules, report) =
            import_sublime_keymap_jsonc(raw).unwrap_or_else(|e| panic!("import failed: {e}"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].command_id, "editor.split_selections_into_words");
        assert_eq!(report.blocked_safety_chords.len(), 2);
    }
}
