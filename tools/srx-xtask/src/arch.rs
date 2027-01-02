#![forbid(unsafe_code)]

//! Pure-`std` five-layer monotonic architecture gate (`cargo xtask arch check`).
//!
//! Enforces `design/rings.md` and `adr/0034-rings.md`:
//! - Every `[workspace].members` crate belongs to exactly one layer `L0`..`L4`.
//! - A crate in `L_i` may depend (`[dependencies]` and `[target.*.dependencies]`)
//!   only on `L_j` where `j <= i`.
//! - `L0` and `L1` crates may not depend on forbidden crates (`ort`, `aya`,
//!   `aya-ebpf`, `biscuit-auth`, `difftastic`, `librqbit`).
//! - Existing baseline upward/excluded edges are ratcheted in
//!   [`LEGACY_UPWARD_RATCHET`] until Phase 1/Track H severs them; `--strict`
//!   fails if any legacy edge remains.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_ARCH_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Canonical 46-crate workspace layer assignment (`L0` = `0` .. `L4` = `4`).
pub const LAYER_MAP: &[(&str, u8)] = &[
    // L0 — Micro-Kernel (11 crates)
    ("srx-proto-sys", 0),
    ("srx-proto", 0),
    ("srx-sys", 0),
    ("srx-policy", 0),
    ("srx-sandbox-sys", 0),
    ("srx-sandbox", 0),
    ("srx-pty-sys", 0),
    ("srx-pty", 0),
    ("srx-kernel", 0),
    ("srx-store", 0),
    ("srxd", 0),
    // L1 — Core Engine, Headless UI Kit, and CLI/TUI (10 crates)
    ("srx-vcs", 1),
    ("srx-llm", 1),
    ("srx-agent", 1),
    ("srx-verify", 1),
    ("srx-lint", 1),
    ("srx-editor", 1),
    ("srx-icons", 1),
    ("srx-kit", 1),
    ("srx-tui", 1),
    ("srx", 1),
    // L2 — Rooms, Workbench, Extensions (9 crates)
    ("srx-oracle", 2),
    ("srx-dream", 2),
    ("srx-mcp", 2),
    ("srx-collab", 2),
    ("srx-index-sys", 2),
    ("srx-index", 2),
    ("srx-ui", 2),
    ("srx-debug", 2),
    ("srx-lsp", 2),
    // L3 — Thin Surfaces and Sync (6 crates)
    ("srx-relay", 3),
    ("srx-web", 3),
    ("srx-mobile", 3),
    ("srx-remote", 3),
    ("srx-telemetry", 3),
    ("srx-pair", 3),
    // L4 — Capability Packs and Harness (10 crates)
    ("srx-voice", 4),
    ("srx-webview", 4),
    ("srx-bots", 4),
    ("srx-computer", 4),
    ("srx-onnx", 4),
    ("srx-wit", 4),
    ("srx-wasm", 4),
    ("srx-cluster", 4),
    ("srx-design", 4),
    ("srx-drive", 4),
];

/// External crates excluded from `L0` and `L1` normal dependencies.
pub const L0_L1_FORBIDDEN_CRATES: &[&str] = &[
    "ort",
    "aya",
    "aya-ebpf",
    "biscuit-auth",
    "difftastic",
    "librqbit",
];

/// Sibling-repository crate prefixes prohibited across all Cargo dependency sections (`ADR-0040`).
pub const FORBIDDEN_SIBLING_PREFIXES: &[&str] = &["pn-", "sn-", "mn-"];

/// Sibling-repository crate names prohibited across all Cargo dependency sections (`ADR-0040`).
pub const FORBIDDEN_SIBLING_NAMES: &[&str] = &["srx-sn", "srx-sbc"];

/// Sibling-repository relative path prefixes prohibited across all Cargo dependency sections (`ADR-0040`).
/// Path-linked `apps/<name>/` application submodules are permitted under `ADR-0056`.
pub const FORBIDDEN_SIBLING_PATH_PREFIXES: &[&str] = &["mandrh/", "prangri/", "shulni/"];

/// Crate-scoped forbidden normal dependencies (`(owner_crate, forbidden_dep)`).
pub const CRATE_FORBIDDEN_DEPS: &[(&str, &str)] = &[
    ("srx-relay", "rusqlite"),
    ("srx-relay", "libsqlite3-sys"),
    ("srxd", "rustls"),
    ("srxd", "iroh"),
    ("srxd", "wasmtime"),
    ("srxd", "candle-core"),
    ("srxd", "candle-nn"),
    ("srxd", "candle-transformers"),
    ("srxd", "tree-sitter"),
    ("srxd", "hyper"),
    ("srxd", "reqwest"),
    ("srx-kernel", "tree-sitter"),
    ("srx-store", "tree-sitter"),
];

/// Legacy upward-edge ratchet — empty since Wave 6 severed all `21` baseline edges.
///
/// Any new upward edge fails `cargo xtask arch check` immediately.
pub const LEGACY_UPWARD_RATCHET: &[(&str, &str)] = &[];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchReport {
    pub mapped_crates: usize,
    pub upward_edges: Vec<(String, String, String)>,
    pub new_violations: Vec<(String, String, String)>,
    pub stale_ratchet: Vec<(String, String)>,
    pub forbidden_deps: Vec<(String, String)>,
    pub unmapped_members: Vec<String>,
    pub unknown_mapped: Vec<String>,
}

impl ArchReport {
    pub fn is_ok(&self, strict: bool) -> bool {
        self.unmapped_members.is_empty()
            && self.unknown_mapped.is_empty()
            && self.forbidden_deps.is_empty()
            && self.new_violations.is_empty()
            && self.stale_ratchet.is_empty()
            && (!strict || self.upward_edges.is_empty())
    }
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut strict = false;
    let mut json = false;
    let sub = match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => {
            println!("Usage: cargo xtask arch check [--strict] [--json]");
            return Ok(());
        }
        Some(other) => other,
    };
    if sub != "check" {
        return Err(format!("Unknown arch subcommand '{sub}'. Use check."));
    }
    for flag in &args[1..] {
        match flag.as_str() {
            "--strict" => strict = true,
            "--json" => json = true,
            "-h" | "--help" => {
                println!("Usage: cargo xtask arch check [--strict] [--json]");
                return Ok(());
            }
            other => {
                return Err(format!(
                    "Unknown arch check flag '{other}'. Use --strict|--json."
                ));
            }
        }
    }

    let report = check_repo(repo_root)?;
    if json {
        print_json(&report, strict);
    } else {
        print_human(&report, strict);
    }
    if report.is_ok(strict) {
        Ok(())
    } else {
        Err("Architecture layer check failed.".to_owned())
    }
}

pub fn check_repo(repo_root: &Path) -> Result<ArchReport, String> {
    let root_toml_path = repo_root.join("Cargo.toml");
    let root_toml =
        crate::dispatch::read_regular_utf8_capped(&root_toml_path, MAX_ARCH_MANIFEST_BYTES)
            .map_err(|e| format!("Failed to read {}: {e}", root_toml_path.display()))?;
    let member_paths = parse_workspace_members(&root_toml)?;

    let mut manifests = BTreeMap::new();
    for rel in member_paths {
        let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_owned();
        let manifest_path = repo_root.join(&rel).join("Cargo.toml");
        let src =
            crate::dispatch::read_regular_utf8_capped(&manifest_path, MAX_ARCH_MANIFEST_BYTES)
                .map_err(|e| format!("Failed to read {}: {e}", manifest_path.display()))?;
        manifests.insert(name, src);
    }
    Ok(evaluate(&manifests, LAYER_MAP, LEGACY_UPWARD_RATCHET))
}

pub fn evaluate(
    manifests: &BTreeMap<String, String>,
    layer_map: &[(&str, u8)],
    ratchet: &[(&str, &str)],
) -> ArchReport {
    let layers: BTreeMap<&str, u8> = layer_map.iter().copied().collect();
    let ratchet_set: BTreeSet<(&str, &str)> = ratchet.iter().copied().collect();
    let forbidden_set: BTreeSet<&str> = L0_L1_FORBIDDEN_CRATES.iter().copied().collect();
    let crate_forbidden_set: BTreeSet<(&str, &str)> =
        CRATE_FORBIDDEN_DEPS.iter().copied().collect();

    let mut unmapped_members = Vec::new();
    for name in manifests.keys() {
        if !layers.contains_key(name.as_str()) {
            unmapped_members.push(name.clone());
        }
    }
    let mut unknown_mapped = Vec::new();
    for &name in layers.keys() {
        if !manifests.contains_key(name) {
            unknown_mapped.push(name.to_owned());
        }
    }

    let mut upward_edges = Vec::new();
    let mut new_violations = Vec::new();
    let mut forbidden_deps = Vec::new();
    let mut seen_ratchet: BTreeSet<(String, String)> = BTreeSet::new();

    for (crate_name, src) in manifests {
        let Some(&from_layer) = layers.get(crate_name.as_str()) else {
            continue;
        };
        let deps = parse_normal_deps(src);
        let mut crate_forbidden_seen: BTreeSet<String> = BTreeSet::new();
        for dep in deps {
            if ((from_layer <= 1 && forbidden_set.contains(dep.as_str()))
                || crate_forbidden_set.contains(&(crate_name.as_str(), dep.as_str())))
                && crate_forbidden_seen.insert(dep.clone())
            {
                forbidden_deps.push((crate_name.clone(), dep.clone()));
            }
            if !dep.starts_with("srx") {
                continue;
            }
            let reason = match layers.get(dep.as_str()) {
                Some(&to_layer) if to_layer > from_layer => {
                    Some(format!("L{from_layer}->L{to_layer}"))
                }
                Some(_) => None,
                None => Some(format!("L{from_layer}->excluded")),
            };
            if let Some(edge_kind) = reason {
                let is_ratcheted = ratchet_set.contains(&(crate_name.as_str(), dep.as_str()));
                upward_edges.push((crate_name.clone(), dep.clone(), edge_kind.clone()));
                if is_ratcheted {
                    seen_ratchet.insert((crate_name.clone(), dep));
                } else {
                    new_violations.push((crate_name.clone(), dep, edge_kind));
                }
            }
        }
        let (all_deps, all_paths) = parse_all_deps_and_paths(src);
        for dep in all_deps {
            if is_forbidden_sibling_dep(&dep) && crate_forbidden_seen.insert(dep.clone()) {
                forbidden_deps.push((crate_name.clone(), dep));
            }
        }
        for path in all_paths {
            if is_forbidden_sibling_path(&path) {
                let tag = format!("path:{path}");
                if crate_forbidden_seen.insert(tag.clone()) {
                    forbidden_deps.push((crate_name.clone(), tag));
                }
            }
        }
    }

    let mut stale_ratchet = Vec::new();
    for &(from, to) in &ratchet_set {
        if !seen_ratchet.contains(&(from.to_owned(), to.to_owned())) {
            stale_ratchet.push((from.to_owned(), to.to_owned()));
        }
    }

    ArchReport {
        mapped_crates: layers.len(),
        upward_edges,
        new_violations,
        stale_ratchet,
        forbidden_deps,
        unmapped_members,
        unknown_mapped,
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

pub fn parse_workspace_members(root_toml: &str) -> Result<Vec<String>, String> {
    let mut in_workspace = false;
    let mut in_members = false;
    let mut out = Vec::new();

    for raw in root_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && !in_members {
            in_workspace = line == "[workspace]";
            continue;
        }
        if !in_workspace {
            continue;
        }
        if !in_members {
            if let Some(rest) = line.strip_prefix("members") {
                let rest = rest.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    in_members = true;
                    extract_quoted_strings(after_eq, &mut out);
                    if after_eq.contains(']') {
                        break;
                    }
                }
            }
            continue;
        }
        extract_quoted_strings(line, &mut out);
        if line.contains(']') {
            break;
        }
    }

    if out.is_empty() {
        return Err("No [workspace].members entries parsed from Cargo.toml.".to_owned());
    }
    Ok(out)
}

fn extract_quoted_strings(segment: &str, out: &mut Vec<String>) {
    let mut chars = segment.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut val = String::new();
            for inner in chars.by_ref() {
                if inner == quote {
                    break;
                }
                val.push(inner);
            }
            if !val.is_empty() {
                out.push(val);
            }
        }
    }
}

fn is_normal_deps_header(header: &str) -> bool {
    if header == "[dependencies]" {
        return true;
    }
    header.starts_with("[target.") && header.ends_with(".dependencies]")
}

fn parse_dep_subtable_name(header: &str) -> Option<String> {
    let inner = header.strip_prefix('[')?.strip_suffix(']')?;
    if let Some(rest) = inner.strip_prefix("dependencies.") {
        return Some(rest.trim_matches('"').trim_matches('\'').to_owned());
    }
    if inner.starts_with("target.")
        && let Some(idx) = inner.rfind(".dependencies.")
    {
        let rest = &inner[idx + ".dependencies.".len()..];
        return Some(rest.trim_matches('"').trim_matches('\'').to_owned());
    }
    None
}

fn is_any_deps_header(header: &str) -> bool {
    if matches!(
        header,
        "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]"
    ) {
        return true;
    }
    header.starts_with("[target.")
        && (header.ends_with(".dependencies]")
            || header.ends_with(".dev-dependencies]")
            || header.ends_with(".build-dependencies]"))
}

fn parse_any_dep_subtable_name(header: &str) -> Option<String> {
    let inner = header.strip_prefix('[')?.strip_suffix(']')?;
    for section in ["dependencies.", "dev-dependencies.", "build-dependencies."] {
        if let Some(rest) = inner.strip_prefix(section) {
            return Some(rest.trim_matches('"').trim_matches('\'').to_owned());
        }
    }
    if inner.starts_with("target.") {
        for marker in [
            ".dependencies.",
            ".dev-dependencies.",
            ".build-dependencies.",
        ] {
            if let Some(idx) = inner.rfind(marker) {
                let rest = &inner[idx + marker.len()..];
                return Some(rest.trim_matches('"').trim_matches('\'').to_owned());
            }
        }
    }
    None
}

fn parse_inline_string_field(rhs: &str, needle: &str) -> Option<String> {
    let mut rest = rhs;
    while let Some(idx) = rest.find(needle) {
        let before_ok = idx == 0
            || (!rest.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[idx - 1] != b'_');
        let after = rest[idx + needle.len()..].trim_start();
        if before_ok && let Some(after_eq) = after.strip_prefix('=') {
            let mut vals = Vec::new();
            extract_quoted_strings(after_eq.trim_start(), &mut vals);
            if let Some(first) = vals.into_iter().next() {
                return Some(first);
            }
        }
        rest = &rest[idx + needle.len()..];
    }
    None
}

fn parse_package_override(rhs: &str) -> Option<String> {
    parse_inline_string_field(rhs, "package")
}

fn parse_path_field(rhs: &str) -> Option<String> {
    parse_inline_string_field(rhs, "path")
}

fn is_forbidden_sibling_dep(dep: &str) -> bool {
    FORBIDDEN_SIBLING_NAMES.contains(&dep)
        || FORBIDDEN_SIBLING_PREFIXES
            .iter()
            .any(|prefix| dep.starts_with(prefix))
}

fn is_forbidden_sibling_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let mut trimmed = normalized.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix("../") {
            trimmed = rest;
        } else {
            break;
        }
    }
    FORBIDDEN_SIBLING_PATH_PREFIXES.iter().any(|prefix| {
        let needle = format!("/{prefix}");
        let bare = prefix.trim_end_matches('/');
        trimmed == bare || trimmed.starts_with(prefix) || normalized.contains(&needle)
    })
}

/// Parses normalized package names and `path` values across `[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]`, `[target.*.*dependencies]`, and subtables.
pub fn parse_all_deps_and_paths(cargo_toml: &str) -> (BTreeSet<String>, Vec<String>) {
    let mut deps = BTreeSet::new();
    let mut paths = Vec::new();
    let mut in_dep_table = false;
    let mut active_subtable: Option<String> = None;
    let mut subtable_pkg: Option<String> = None;

    for raw in cargo_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = active_subtable.take() {
                deps.insert(subtable_pkg.take().unwrap_or(prev));
            }
            if is_any_deps_header(line) {
                in_dep_table = true;
            } else if let Some(sub) = parse_any_dep_subtable_name(line) {
                in_dep_table = false;
                active_subtable = Some(sub);
            } else {
                in_dep_table = false;
            }
            continue;
        }
        if let Some((key_raw, rhs_raw)) = line.split_once('=') {
            let key = key_raw.trim();
            let rhs = rhs_raw.trim();
            if active_subtable.is_some() {
                if key == "package" {
                    let mut vals = Vec::new();
                    extract_quoted_strings(rhs, &mut vals);
                    if let Some(first) = vals.into_iter().next() {
                        subtable_pkg = Some(first);
                    }
                } else if key == "path" {
                    let mut vals = Vec::new();
                    extract_quoted_strings(rhs, &mut vals);
                    if let Some(first) = vals.into_iter().next() {
                        paths.push(first);
                    }
                }
                continue;
            }
            if in_dep_table {
                let mut key_parts = key.split('.');
                let dep_key = key_parts.next().unwrap_or(key).trim();
                let dep_field = key_parts.next().map(str::trim);
                let dep_name = dep_key.trim_matches('"').trim_matches('\'');
                match dep_field {
                    Some("package") => {
                        let mut vals = Vec::new();
                        extract_quoted_strings(rhs, &mut vals);
                        if let Some(first) = vals.into_iter().next() {
                            deps.insert(first);
                        }
                    }
                    Some("path") => {
                        let mut vals = Vec::new();
                        extract_quoted_strings(rhs, &mut vals);
                        if let Some(first) = vals.into_iter().next() {
                            paths.push(first);
                        }
                        if !dep_name.is_empty() {
                            deps.insert(dep_name.to_owned());
                        }
                    }
                    _ => {
                        let resolved =
                            parse_package_override(rhs).unwrap_or_else(|| dep_name.to_owned());
                        if !resolved.is_empty() {
                            deps.insert(resolved);
                        }
                        if let Some(p) = parse_path_field(rhs) {
                            paths.push(p);
                        }
                    }
                }
            }
        }
    }
    if let Some(prev) = active_subtable {
        deps.insert(subtable_pkg.unwrap_or(prev));
    }
    (deps, paths)
}

/// Parses normalized package names from `[dependencies]` and `[target.*.dependencies]`.
/// Ignores `[dev-dependencies]` and `[build-dependencies]`.
pub fn parse_normal_deps(cargo_toml: &str) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let mut in_normal_table = false;
    let mut active_subtable: Option<String> = None;
    let mut subtable_pkg: Option<String> = None;

    for raw in cargo_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = active_subtable.take() {
                deps.insert(subtable_pkg.take().unwrap_or(prev));
            }
            if is_normal_deps_header(line) {
                in_normal_table = true;
            } else if let Some(sub) = parse_dep_subtable_name(line) {
                in_normal_table = false;
                active_subtable = Some(sub);
            } else {
                in_normal_table = false;
            }
            continue;
        }
        if let Some((key_raw, rhs_raw)) = line.split_once('=') {
            let key = key_raw.trim();
            let rhs = rhs_raw.trim();
            if active_subtable.is_some() {
                if key == "package" {
                    let mut vals = Vec::new();
                    extract_quoted_strings(rhs, &mut vals);
                    if let Some(first) = vals.into_iter().next() {
                        subtable_pkg = Some(first);
                    }
                }
                continue;
            }
            if in_normal_table {
                let dep_key = key.split('.').next().unwrap_or(key).trim();
                let dep_name = dep_key.trim_matches('"').trim_matches('\'');
                let resolved = parse_package_override(rhs).unwrap_or_else(|| dep_name.to_owned());
                if !resolved.is_empty() {
                    deps.insert(resolved);
                }
            }
        }
    }
    if let Some(prev) = active_subtable {
        deps.insert(subtable_pkg.unwrap_or(prev));
    }
    deps
}

fn print_human(report: &ArchReport, strict: bool) {
    if !report.unmapped_members.is_empty() {
        println!(
            "FAIL [UNMAPPED_MEMBER]: {}",
            report.unmapped_members.join(", ")
        );
    }
    if !report.unknown_mapped.is_empty() {
        println!(
            "FAIL [UNKNOWN_LAYER_ENTRY]: {}",
            report.unknown_mapped.join(", ")
        );
    }
    for (from, dep) in &report.forbidden_deps {
        println!("FAIL [L0_L1_FORBIDDEN_DEP]: {from} -> {dep}");
    }
    for (from, to, kind) in &report.new_violations {
        println!("FAIL [UPWARD_EDGE]: {from} -> {to} ({kind})");
    }
    for (from, to) in &report.stale_ratchet {
        println!("FAIL [STALE_RATCHET]: {from} -> {to} (remove from LEGACY_UPWARD_RATCHET)");
    }
    if strict {
        for (from, to, kind) in &report.upward_edges {
            println!("FAIL [STRICT_UPWARD_EDGE]: {from} -> {to} ({kind})");
        }
    }
    if report.is_ok(strict) {
        println!(
            "OK: arch check mapped={} upward_ratcheted={} new_violations=0 forbidden=0 strict={strict}",
            report.mapped_crates,
            report.upward_edges.len()
        );
    }
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn print_json(report: &ArchReport, strict: bool) {
    let edges: Vec<String> = report
        .upward_edges
        .iter()
        .map(|(f, t, k)| {
            format!(
                "{{\"from\":\"{}\",\"to\":\"{}\",\"kind\":\"{}\"}}",
                json_escape(f),
                json_escape(t),
                json_escape(k)
            )
        })
        .collect();
    let new_v: Vec<String> = report
        .new_violations
        .iter()
        .map(|(f, t, k)| {
            format!(
                "{{\"from\":\"{}\",\"to\":\"{}\",\"kind\":\"{}\"}}",
                json_escape(f),
                json_escape(t),
                json_escape(k)
            )
        })
        .collect();
    println!(
        "{{\"ok\":{},\"strict\":{},\"mapped_crates\":{},\"upward_edges\":[{}],\"new_violations\":[{}],\"stale_ratchet\":{},\"forbidden_deps\":{},\"unmapped_members\":{},\"unknown_mapped\":{}}}",
        report.is_ok(strict),
        strict,
        report.mapped_crates,
        edges.join(","),
        new_v.join(","),
        report.stale_ratchet.len(),
        report.forbidden_deps.len(),
        report.unmapped_members.len(),
        report.unknown_mapped.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_map_has_exact_46_crates_with_no_duplicates() {
        assert_eq!(LAYER_MAP.len(), 46);
        let mut counts = [0usize; 5];
        let mut seen = BTreeSet::new();
        for &(name, layer) in LAYER_MAP {
            assert!(seen.insert(name), "duplicate crate in LAYER_MAP: {name}");
            assert!((layer as usize) < 5, "invalid layer for {name}: {layer}");
            counts[layer as usize] += 1;
        }
        assert_eq!(counts, [11, 10, 9, 6, 10]);
    }

    #[test]
    fn legacy_ratchet_is_empty() {
        assert!(
            LEGACY_UPWARD_RATCHET.is_empty(),
            "expected empty LEGACY_UPWARD_RATCHET after Wave 6, found {LEGACY_UPWARD_RATCHET:?}"
        );
    }

    #[test]
    fn parse_normal_deps_ignores_dev_and_build_and_handles_renames() {
        let toml = r#"
[package]
name = "sample"

[dependencies]
srx-proto = { workspace = true }
srx-policy.workspace = true
renamed = { package = "ort", version = "2.0" }

[target.'cfg(unix)'.dependencies]
srx-mcp = { workspace = true }

[dependencies.srx-web]
workspace = true

[dev-dependencies]
srx-ui = { workspace = true }

[build-dependencies]
srx-cluster = { workspace = true }
"#;
        let deps = parse_normal_deps(toml);
        assert!(deps.contains("srx-proto"));
        assert!(deps.contains("srx-policy"));
        assert!(deps.contains("ort"));
        assert!(deps.contains("srx-mcp"));
        assert!(deps.contains("srx-web"));
        assert!(!deps.contains("srx-ui"));
        assert!(!deps.contains("srx-cluster"));
    }

    #[test]
    fn evaluate_enforces_ratchet_strict_and_l0_l1_forbidden_crates() {
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "srx-a".to_owned(),
            "[dependencies]\nsrx-b.workspace = true\nort = \"2\"\n".to_owned(),
        );
        manifests.insert("srx-b".to_owned(), "[dependencies]\n".to_owned());
        let layers = &[("srx-a", 0), ("srx-b", 2)];

        // Ratcheted upward edge still fails on forbidden L0 dep `ort`.
        let rep = evaluate(&manifests, layers, &[("srx-a", "srx-b")]);
        assert!(!rep.is_ok(false));
        assert_eq!(rep.forbidden_deps.len(), 1);
        assert!(rep.new_violations.is_empty());

        // Without forbidden dep, ratchet passes non-strict and fails --strict.
        manifests.insert(
            "srx-a".to_owned(),
            "[dependencies]\nsrx-b.workspace = true\n".to_owned(),
        );
        let rep2 = evaluate(&manifests, layers, &[("srx-a", "srx-b")]);
        assert!(rep2.is_ok(false));
        assert!(!rep2.is_ok(true));

        // Stale ratchet entry fails non-strict.
        manifests.insert("srx-a".to_owned(), "[dependencies]\n".to_owned());
        let rep3 = evaluate(&manifests, layers, &[("srx-a", "srx-b")]);
        assert!(!rep3.is_ok(false));
        assert_eq!(rep3.stale_ratchet.len(), 1);

        // Unratcheted upward edge fails non-strict.
        manifests.insert(
            "srx-a".to_owned(),
            "[dependencies]\nsrx-b.workspace = true\n".to_owned(),
        );
        let rep4 = evaluate(&manifests, layers, &[]);
        assert!(!rep4.is_ok(false));
        assert_eq!(rep4.new_violations.len(), 1);
    }

    #[test]
    fn evaluate_enforces_crate_scoped_forbidden_deps() {
        let mut manifests = BTreeMap::new();
        manifests.insert(
            "srx-relay".to_owned(),
            "[dependencies]\nrusqlite.workspace = true\n".to_owned(),
        );
        let layers = &[("srx-relay", 3)];
        let rep = evaluate(&manifests, layers, &[]);
        assert!(!rep.is_ok(false));
        assert!(!rep.is_ok(true));
        assert_eq!(
            rep.forbidden_deps,
            vec![("srx-relay".to_owned(), "rusqlite".to_owned())]
        );

        manifests.insert(
            "srx-relay".to_owned(),
            "[dependencies]\nlibsqlite3-sys = \"0.35\"\n".to_owned(),
        );
        let rep2 = evaluate(&manifests, layers, &[]);
        assert!(!rep2.is_ok(false));
        assert_eq!(
            rep2.forbidden_deps,
            vec![("srx-relay".to_owned(), "libsqlite3-sys".to_owned())]
        );

        let mut srxd_manifests = BTreeMap::new();
        srxd_manifests.insert(
            "srxd".to_owned(),
            "[dependencies]\nrustls.workspace = true\nreqwest = \"0.12\"\ncandle-core = \"0.11\"\ntree-sitter = \"0.25\"\n".to_owned(),
        );
        srxd_manifests.insert(
            "srx-kernel".to_owned(),
            "[dependencies]\ntree-sitter = \"0.25\"\n".to_owned(),
        );
        srxd_manifests.insert(
            "srx-store".to_owned(),
            "[dependencies]\ntree-sitter = \"0.25\"\n".to_owned(),
        );
        let heavy_layers = &[("srxd", 3), ("srx-kernel", 0), ("srx-store", 0)];
        let rep3 = evaluate(&srxd_manifests, heavy_layers, &[]);
        assert!(!rep3.is_ok(false));
        assert!(!rep3.is_ok(true));
        assert_eq!(rep3.forbidden_deps.len(), 6);
    }

    #[test]
    fn evaluate_blocks_sibling_deps_and_paths_in_all_sections() {
        let layers = &[("srx-a", 1)];

        // dev-dependencies: pn-core, mn-abi, srx-sbc
        let mut dev_m = BTreeMap::new();
        dev_m.insert(
            "srx-a".to_owned(),
            "[dev-dependencies]\npn-core = \"0.1\"\nmn-abi = \"0.1\"\nsrx-sbc = \"0.1\"\n"
                .to_owned(),
        );
        let rep = evaluate(&dev_m, layers, &[]);
        assert!(!rep.is_ok(false));
        assert_eq!(
            rep.forbidden_deps,
            vec![
                ("srx-a".to_owned(), "mn-abi".to_owned()),
                ("srx-a".to_owned(), "pn-core".to_owned()),
                ("srx-a".to_owned(), "srx-sbc".to_owned()),
            ]
        );

        // build-dependencies: sn-base, srx-sn (plus renamed package)
        let mut build_m = BTreeMap::new();
        build_m.insert(
            "srx-a".to_owned(),
            "[build-dependencies]\nsn-base = \"0.1\"\nfoo = { package = \"srx-sn\", version = \"0.1\" }\n"
                .to_owned(),
        );
        let rep2 = evaluate(&build_m, layers, &[]);
        assert!(!rep2.is_ok(false));
        assert_eq!(
            rep2.forbidden_deps,
            vec![
                ("srx-a".to_owned(), "sn-base".to_owned()),
                ("srx-a".to_owned(), "srx-sn".to_owned()),
            ]
        );

        // path dependencies into mandrh/, prangri/, shulni/ across normal/dev/build subtables
        let mut path_m = BTreeMap::new();
        path_m.insert(
            "srx-a".to_owned(),
            r#"
[dependencies]
helper_a = { path = "../../mandrh/crates/mn-abi" }

[dev-dependencies.helper_b]
path = "../prangri/crates/pn-ffi"

[target.'cfg(unix)'.build-dependencies]
helper_c = { path = "../shulni/crates/srx-sn" }
"#
            .to_owned(),
        );
        let rep3 = evaluate(&path_m, layers, &[]);
        assert!(!rep3.is_ok(false));
        assert_eq!(
            rep3.forbidden_deps,
            vec![
                (
                    "srx-a".to_owned(),
                    "path:../../mandrh/crates/mn-abi".to_owned()
                ),
                (
                    "srx-a".to_owned(),
                    "path:../prangri/crates/pn-ffi".to_owned()
                ),
                (
                    "srx-a".to_owned(),
                    "path:../shulni/crates/srx-sn".to_owned()
                ),
            ]
        );

        let mut app_m = BTreeMap::new();
        app_m.insert(
            "srx-a".to_owned(),
            r#"
[package]
name = "srx-a"

[dependencies]
granth_core = { path = "../../apps/granth/crates/granth-core" }
"#
            .to_owned(),
        );
        let rep_app = evaluate(&app_m, layers, &[]);
        assert!(
            rep_app.is_ok(false),
            "apps/<name>/ path-linked submodule crates must be allowed: {:?}",
            rep_app.forbidden_deps
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardening_check_repo_rejects_symlink_cargo_toml() -> Result<(), Box<dyn std::error::Error>> {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-xtask-arch-hardening-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;

        let real = dir.join("real-Cargo.toml");
        fs::write(&real, "[workspace]\nmembers = []\n")?;
        std::os::unix::fs::symlink(&real, dir.join("Cargo.toml"))?;
        assert!(
            check_repo(&dir).is_err(),
            "expected symlinked Cargo.toml to be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
