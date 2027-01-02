//! Hash-anchored line editing with 3-char Crockford tags and 2-retry escalation (`V-AGT-03, 17`).

use crate::AgentError;
use sha2::{Digest, Sha256};

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Fallback edit mode activated after two consecutive stale hash-anchor retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditFallbackMode {
    HashAnchored,
    ApplyPatch,
}

/// Line mutation checked against a truncated SHA-256 line digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashAnchoredEdit {
    pub file_id: String,
    pub start_line: u32,
    pub end_line: u32,
    pub expected_line_hash: [u8; 8],
    pub expected_tag: [u8; 3],
    pub replacement: String,
}

/// Result returned when an edit succeeds or supplies fresh anchors after rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashAnchorOutcome {
    pub updated_content: String,
    pub fallback_mode: EditFallbackMode,
    pub stale_retries: u8,
}

/// Fresh anchor descriptor returned when an edit is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshAnchor {
    pub line: u32,
    pub hash: [u8; 8],
    pub tag: [u8; 3],
}

/// Computes the 8-byte truncated SHA-256 hash and 3-char Crockford tag for one normalized line.
pub fn compute_line_anchor(line: &str) -> ([u8; 8], [u8; 3]) {
    let normalized = line.trim();
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hash = [0u8; 8];
    hash.copy_from_slice(&digest[..8]);
    let b0 = usize::from(hash[0] & 0x1f);
    let b1 = usize::from(hash[1] & 0x1f);
    let b2 = usize::from(hash[2] & 0x1f);
    let tag = [CROCKFORD[b0], CROCKFORD[b1], CROCKFORD[b2]];
    (hash, tag)
}

/// Computes fresh anchors for every 1-based line in `content`.
pub fn fresh_anchors(content: &str) -> Vec<FreshAnchor> {
    content
        .lines()
        .enumerate()
        .map(|(idx, line)| {
            let (hash, tag) = compute_line_anchor(line);
            FreshAnchor {
                line: (idx as u32).saturating_add(1),
                hash,
                tag,
            }
        })
        .collect()
}

/// Applies `edit` only when the anchor matches, escalating to `ApplyPatch` after 2 stale retries.
pub fn apply_hash_anchored_edit(
    content: &str,
    edit: &HashAnchoredEdit,
    prior_stale_retries: u8,
) -> Result<HashAnchorOutcome, (AgentError, EditFallbackMode, Vec<FreshAnchor>)> {
    let rows = split_line_endings(content);
    if edit.start_line == 0 || edit.end_line < edit.start_line {
        let retries = prior_stale_retries.saturating_add(1);
        let mode = fallback_for_retries(retries);
        return Err((
            AgentError::StaleAnchor {
                line: edit.start_line,
            },
            mode,
            fresh_anchors(content),
        ));
    }
    let start_idx = (edit.start_line - 1) as usize;
    let end_idx = (edit.end_line - 1) as usize;
    if end_idx >= rows.len() {
        let retries = prior_stale_retries.saturating_add(1);
        let mode = fallback_for_retries(retries);
        return Err((
            AgentError::StaleAnchor {
                line: edit.start_line,
            },
            mode,
            fresh_anchors(content),
        ));
    }

    let (actual_hash, actual_tag) = compute_line_anchor(rows[start_idx].0);
    if actual_hash != edit.expected_line_hash || actual_tag != edit.expected_tag {
        let retries = prior_stale_retries.saturating_add(1);
        let mode = fallback_for_retries(retries);
        return Err((
            AgentError::StaleAnchor {
                line: edit.start_line,
            },
            mode,
            fresh_anchors(content),
        ));
    }

    // Rebuild the file keeping each untouched line's own terminator. A new line
    // takes the terminator of the line it replaces. The last new line takes the
    // terminator that followed the replaced block, so a final newline or a
    // trailing CRLF stays. Extra inserted lines take a neighbour's terminator.
    // str::lines() drops any CRLF the model put in the replacement, so the new
    // text adopts the file's endings.
    let tail_ending = rows[end_idx].1;
    let interior_ending = interior_line_ending(&rows, start_idx, end_idx);
    let replaced = &rows[start_idx..=end_idx];
    let new_lines: Vec<&str> = edit.replacement.lines().collect();

    let mut updated = String::with_capacity(content.len() + edit.replacement.len());
    for (text, ending) in &rows[..start_idx] {
        updated.push_str(text);
        updated.push_str(ending);
    }
    for (j, line) in new_lines.iter().enumerate() {
        updated.push_str(line);
        let ending = if j + 1 == new_lines.len() {
            tail_ending
        } else if j + 1 < replaced.len() {
            replaced[j].1
        } else {
            interior_ending
        };
        updated.push_str(ending);
    }
    for (text, ending) in &rows[end_idx + 1..] {
        updated.push_str(text);
        updated.push_str(ending);
    }
    Ok(HashAnchorOutcome {
        updated_content: updated,
        fallback_mode: EditFallbackMode::HashAnchored,
        stale_retries: 0,
    })
}

/// Splits `content` into `(line, terminator)` rows whose texts and count match
/// [`str::lines`]. The terminator is `"\r\n"`, `"\n"`, or `""` for a final line
/// with no terminator. Only `\n` separates lines, so a lone `\r` stays in the
/// line text, exactly as [`str::lines`] keeps it.
fn split_line_endings(content: &str) -> Vec<(&str, &str)> {
    let bytes = content.as_bytes();
    let mut rows = Vec::new();
    let mut start = 0usize;
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            if i > start && bytes[i - 1] == b'\r' {
                rows.push((&content[start..i - 1], "\r\n"));
            } else {
                rows.push((&content[start..i], "\n"));
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        rows.push((&content[start..], ""));
    }
    rows
}

/// Picks a non-empty terminator for lines inserted between new lines, preferring
/// the replaced block, then a neighbour, then the file's prevailing style.
fn interior_line_ending<'a>(
    rows: &[(&'a str, &'a str)],
    start_idx: usize,
    end_idx: usize,
) -> &'a str {
    for (_, ending) in &rows[start_idx..=end_idx] {
        if !ending.is_empty() {
            return ending;
        }
    }
    if start_idx > 0 && !rows[start_idx - 1].1.is_empty() {
        return rows[start_idx - 1].1;
    }
    if end_idx + 1 < rows.len() && !rows[end_idx + 1].1.is_empty() {
        return rows[end_idx + 1].1;
    }
    if rows.iter().any(|(_, e)| *e == "\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn fallback_for_retries(retries: u8) -> EditFallbackMode {
    if retries >= 2 {
        EditFallbackMode::ApplyPatch
    } else {
        EditFallbackMode::HashAnchored
    }
}

/// Maximum bytes hashed while re-anchoring a [`HashAnchoredAnnotation`] in updated text.
pub const MAX_ANNOTATION_REANCHOR_HASH_BYTES: usize = 512 * 1024;

/// Hash-anchored diff review annotation sent back to agents across rebases.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HashAnchoredAnnotation {
    pub annotation_id: String,
    pub file_path: String,
    pub base_oid_hex: String,
    pub line_start: u32,
    pub line_end: u32,
    pub line_blake3_prefix: [u8; 8],
    pub trust_rank: u8,
    pub author: String,
    pub body: String,
}

/// Anchor resolution status after re-checking a [`HashAnchoredAnnotation`] against updated text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnotationAnchorStatus {
    Exact,
    Relocated { new_start: u32, new_end: u32 },
    Orphaned,
}

/// Computes the canonical 8-byte BLAKE3 prefix over a normalized slice of lines.
pub fn compute_annotation_line_prefix(slice: &str) -> [u8; 8] {
    let digest = blake3::hash(slice.as_bytes());
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    prefix
}

fn split_lines_no_trailing_empty(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if let Some(last) = lines.last()
        && last.is_empty()
    {
        let _ = lines.pop();
    }
    for line in &mut lines {
        if let Some(stripped) = line.strip_suffix('\r') {
            *line = stripped;
        }
    }
    lines
}

fn hash_annotation_window(lines: &[&str], budget: &mut usize) -> Option<[u8; 8]> {
    let mut hasher = blake3::Hasher::new();
    for (idx, line) in lines.iter().enumerate() {
        let step = line.len().saturating_add(usize::from(idx > 0));
        if step > *budget {
            return None;
        }
        *budget -= step;
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(line.as_bytes());
    }
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest.as_bytes()[..8]);
    Some(prefix)
}

fn relocated_annotation(start_idx: usize, span_len: usize) -> AnnotationAnchorStatus {
    match (
        u32::try_from(start_idx.saturating_add(1)),
        u32::try_from(start_idx.saturating_add(span_len)),
    ) {
        (Ok(new_start), Ok(new_end)) => AnnotationAnchorStatus::Relocated { new_start, new_end },
        _ => AnnotationAnchorStatus::Orphaned,
    }
}

/// Re-anchors a [`HashAnchoredAnnotation`] against `new_text` using 1-based inclusive lines.
pub fn reanchor_annotation(
    annotation: &HashAnchoredAnnotation,
    new_text: &str,
) -> AnnotationAnchorStatus {
    if annotation.line_start == 0 || annotation.line_end < annotation.line_start {
        return AnnotationAnchorStatus::Orphaned;
    }
    let lines = split_lines_no_trailing_empty(new_text);
    let span_len_u64 = u64::from(annotation.line_end) - u64::from(annotation.line_start) + 1;
    let Ok(span_len) = usize::try_from(span_len_u64) else {
        return AnnotationAnchorStatus::Orphaned;
    };
    if span_len > lines.len() {
        return AnnotationAnchorStatus::Orphaned;
    }

    let max_start = lines.len() - span_len;
    let exact_start = (annotation.line_start - 1) as usize;
    let mut budget = MAX_ANNOTATION_REANCHOR_HASH_BYTES;

    if exact_start <= max_start {
        let Some(prefix) =
            hash_annotation_window(&lines[exact_start..exact_start + span_len], &mut budget)
        else {
            return AnnotationAnchorStatus::Orphaned;
        };
        if prefix == annotation.line_blake3_prefix {
            return AnnotationAnchorStatus::Exact;
        }
    } else {
        let Some(prefix) =
            hash_annotation_window(&lines[max_start..max_start + span_len], &mut budget)
        else {
            return AnnotationAnchorStatus::Orphaned;
        };
        if prefix == annotation.line_blake3_prefix {
            return relocated_annotation(max_start, span_len);
        }
    }

    let center = exact_start.min(max_start);
    let max_dist = center.max(max_start.saturating_sub(center));
    for dist in 1..=max_dist {
        if let Some(cand) = center.checked_sub(dist)
            && cand != exact_start
        {
            let Some(prefix) = hash_annotation_window(&lines[cand..cand + span_len], &mut budget)
            else {
                return AnnotationAnchorStatus::Orphaned;
            };
            if prefix == annotation.line_blake3_prefix {
                return relocated_annotation(cand, span_len);
            }
        }
        if let Some(cand) = center.checked_add(dist)
            && cand <= max_start
            && cand != exact_start
        {
            let Some(prefix) = hash_annotation_window(&lines[cand..cand + span_len], &mut budget)
            else {
                return AnnotationAnchorStatus::Orphaned;
            };
            if prefix == annotation.line_blake3_prefix {
                return relocated_annotation(cand, span_len);
            }
        }
    }
    AnnotationAnchorStatus::Orphaned
}

fn hex_prefix_8(bytes: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Formats a [`HashAnchoredAnnotation`] and its post-rebase status for an agent inbox prompt.
pub fn format_annotation_for_agent_inbox(
    annotation: &HashAnchoredAnnotation,
    status: AnnotationAnchorStatus,
) -> String {
    let prefix_hex = hex_prefix_8(&annotation.line_blake3_prefix);
    match status {
        AnnotationAnchorStatus::Relocated { new_start, new_end } => format!(
            "[Diff Review Annotation {}] {}:L{}-L{} (relocated from L{}-L{}, blake3={}, author={}): {}",
            annotation.annotation_id,
            annotation.file_path,
            new_start,
            new_end,
            annotation.line_start,
            annotation.line_end,
            prefix_hex,
            annotation.author,
            annotation.body,
        ),
        AnnotationAnchorStatus::Exact => format!(
            "[Diff Review Annotation {}] {}:L{}-L{} (anchor=exact, blake3={}, author={}): {}",
            annotation.annotation_id,
            annotation.file_path,
            annotation.line_start,
            annotation.line_end,
            prefix_hex,
            annotation.author,
            annotation.body,
        ),
        AnnotationAnchorStatus::Orphaned => format!(
            "[Diff Review Annotation {}] {}:L{}-L{} (anchor=orphaned, blake3={}, author={}): {}",
            annotation.annotation_id,
            annotation.file_path,
            annotation.line_start,
            annotation.line_end,
            prefix_hex,
            annotation.author,
            annotation.body,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_trailing_blank_lines_and_blank_line_replacements() {
        let content = "alpha\nbeta\n\n";
        let (hash, tag) = compute_line_anchor("alpha");
        let edit = HashAnchoredEdit {
            file_id: "doc.txt".to_owned(),
            start_line: 1,
            end_line: 1,
            expected_line_hash: hash,
            expected_tag: tag,
            replacement: "ALPHA".to_owned(),
        };
        let out = apply_hash_anchored_edit(content, &edit, 0)
            .unwrap_or_else(|e| panic!("edit failed: {:?}", e.0));
        assert_eq!(out.updated_content, "ALPHA\nbeta\n\n");

        let content2 = "alpha\nbeta\n";
        let (hash2, tag2) = compute_line_anchor("beta");
        let blank_edit = HashAnchoredEdit {
            file_id: "doc.txt".to_owned(),
            start_line: 2,
            end_line: 2,
            expected_line_hash: hash2,
            expected_tag: tag2,
            replacement: "\n".to_owned(),
        };
        let out2 = apply_hash_anchored_edit(content2, &blank_edit, 0)
            .unwrap_or_else(|e| panic!("blank edit failed: {:?}", e.0));
        assert_eq!(out2.updated_content, "alpha\n\n");

        let crlf = "alpha\r\nbeta\r\n\r\n";
        let out_crlf = apply_hash_anchored_edit(crlf, &edit, 0)
            .unwrap_or_else(|e| panic!("crlf edit failed: {:?}", e.0));
        assert_eq!(out_crlf.updated_content, "ALPHA\r\nbeta\r\n\r\n");

        let single_blank = "\n";
        let (hb, tb) = compute_line_anchor("");
        let keep_blank = HashAnchoredEdit {
            file_id: "blank.txt".to_owned(),
            start_line: 1,
            end_line: 1,
            expected_line_hash: hb,
            expected_tag: tb,
            replacement: "\n".to_owned(),
        };
        let out_blank = apply_hash_anchored_edit(single_blank, &keep_blank, 0)
            .unwrap_or_else(|e| panic!("single blank failed: {:?}", e.0));
        assert_eq!(out_blank.updated_content, "\n");
    }

    fn edit_lines(content: &str, start: u32, end: u32, replacement: &str) -> HashAnchoredEdit {
        let line = content.lines().nth((start - 1) as usize).unwrap_or("");
        let (hash, tag) = compute_line_anchor(line);
        HashAnchoredEdit {
            file_id: "f".to_owned(),
            start_line: start,
            end_line: end,
            expected_line_hash: hash,
            expected_tag: tag,
            replacement: replacement.to_owned(),
        }
    }

    fn apply(content: &str, e: &HashAnchoredEdit) -> String {
        apply_hash_anchored_edit(content, e, 0)
            .unwrap_or_else(|x| panic!("edit: {:?}", x.0))
            .updated_content
    }

    #[test]
    fn keeps_each_untouched_line_terminator_in_a_mixed_file() {
        // b has an LF ending between two CRLF lines. Only b is replaced, so a
        // and c must keep CRLF and the new line must keep b's LF.
        let content = "a\r\nb\nc\r\n";
        let e = edit_lines(content, 2, 2, "B");
        assert_eq!(apply(content, &e), "a\r\nB\nc\r\n");
    }

    #[test]
    fn hash_anchored_annotation_reanchors_across_unrelated_rebase_and_formats_inbox() {
        let orig_hunk = "pub fn compute(x: i32) -> i32 {\n    x + 1";
        let ann = HashAnchoredAnnotation {
            annotation_id: "ann-01".to_owned(),
            file_path: "src/lib.rs".to_owned(),
            base_oid_hex: "deadbeef".to_owned(),
            line_start: 3,
            line_end: 4,
            line_blake3_prefix: compute_annotation_line_prefix(orig_hunk),
            trust_rank: 3,
            author: "reviewer".to_owned(),
            body: "Check overflow on i32::MAX.".to_owned(),
        };
        let exact_text = "mod a;\nmod b;\npub fn compute(x: i32) -> i32 {\n    x + 1\n}\n";
        assert_eq!(
            reanchor_annotation(&ann, exact_text),
            AnnotationAnchorStatus::Exact
        );

        let rebased_text = "mod z1;\nmod z2;\nmod z3;\nmod a;\nmod b;\npub fn compute(x: i32) -> i32 {\n    x + 1\n}\n";
        let status = reanchor_annotation(&ann, rebased_text);
        assert_eq!(
            status,
            AnnotationAnchorStatus::Relocated {
                new_start: 6,
                new_end: 7,
            }
        );
        let msg = format_annotation_for_agent_inbox(&ann, status);
        assert!(msg.contains("src/lib.rs:L6-L7"));
        assert!(msg.contains("relocated from L3-L4"));
        assert!(msg.contains("Check overflow on i32::MAX."));

        let mutated_text = "mod a;\nmod b;\npub fn compute(x: i64) -> i64 {\n    x + 2\n}\n";
        assert_eq!(
            reanchor_annotation(&ann, mutated_text),
            AnnotationAnchorStatus::Orphaned
        );
    }

    #[test]
    fn multi_line_replacement_takes_each_replaced_lines_ending() {
        let content = "a\r\nb\nc\r\n";
        let e = edit_lines(content, 1, 2, "A\nB");
        // A replaces the CRLF line a, B replaces the LF line b.
        assert_eq!(apply(content, &e), "A\r\nB\nc\r\n");
    }

    #[test]
    fn deletion_keeps_surrounding_endings() {
        let content = "a\r\nb\r\nc\r\n";
        let e = edit_lines(content, 2, 2, "");
        assert_eq!(apply(content, &e), "a\r\nc\r\n");
    }

    #[test]
    fn insertion_at_end_keeps_absent_final_newline() {
        let content = "a\nb"; // no final newline
        let e = edit_lines(content, 2, 2, "b\nc");
        assert_eq!(apply(content, &e), "a\nb\nc");
    }

    #[test]
    fn replace_keeps_absent_final_newline() {
        let content = "a\nb"; // no final newline
        let e = edit_lines(content, 1, 1, "A");
        assert_eq!(apply(content, &e), "A\nb");
    }

    #[test]
    fn lone_cr_in_untouched_line_is_preserved() {
        let content = "head\r\na\rb\r\ntail\r\n";
        let e = edit_lines(content, 1, 1, "HEAD");
        assert_eq!(apply(content, &e), "HEAD\r\na\rb\r\ntail\r\n");
    }

    #[test]
    fn model_crlf_in_replacement_adopts_the_files_ending() {
        let crlf = "a\r\nb\r\nc\r\n";
        let e = edit_lines(crlf, 2, 2, "X\r\nY");
        assert_eq!(apply(crlf, &e), "a\r\nX\r\nY\r\nc\r\n");
        let lf = "a\nb\nc\n";
        let e2 = edit_lines(lf, 2, 2, "X\r\nY");
        assert_eq!(apply(lf, &e2), "a\nX\nY\nc\n");
    }

    #[test]
    fn pure_lf_and_pure_crlf_change_only_the_edited_line() {
        let lf = "a\nb\nc\n";
        assert_eq!(apply(lf, &edit_lines(lf, 2, 2, "B")), "a\nB\nc\n");
        let crlf = "a\r\nb\r\nc\r\n";
        assert_eq!(apply(crlf, &edit_lines(crlf, 2, 2, "B")), "a\r\nB\r\nc\r\n");
    }
}
