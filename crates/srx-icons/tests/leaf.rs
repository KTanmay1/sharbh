//! Leaf-crate invariants for `srx-icons`: zero build dependencies and bounded
//! static theme tables.
//!
//! The gate in `design/brand.md` names `srx-icons` a zero-dependency leaf
//! crate. The budget in `design/manikya.md` holds `STATIC_TABLE_BYTES` below
//! 20 KiB. This test closes gap `0B-5`.

#![forbid(unsafe_code)]

use srx_icons::theme::{STATIC_TABLE_BYTES, static_table_bytes};

/// Manifest of this crate, embedded at compile time.
const MANIFEST: &str = include_str!("../Cargo.toml");

#[test]
fn crate_declares_no_normal_or_build_dependencies() {
    let mut deps = Vec::new();
    let mut in_dep_table = false;
    for raw in MANIFEST.lines() {
        let line = raw.trim();
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let header = inner.trim();
            let is_dev = header.contains("dev-dependencies");
            let names_dependency = header.contains("dependencies");
            // A subtable header such as `[dependencies.foo]` names one dependency.
            let is_subtable = header.contains("dependencies.") && !is_dev;
            if is_subtable {
                deps.push(header.to_owned());
            }
            in_dep_table = names_dependency && !is_dev && !is_subtable;
            continue;
        }
        if in_dep_table && !line.is_empty() && !line.starts_with('#') {
            deps.push(line.to_owned());
        }
    }
    assert!(
        deps.is_empty(),
        "srx-icons must stay a zero-dependency leaf crate; found: {deps:?}"
    );
    assert!(
        !MANIFEST.contains("serde"),
        "srx-icons must not depend on serde"
    );
}

#[test]
fn static_tables_fit_the_20_kib_budget() {
    // 20 KiB equals 20 * 1024 equals 20_480 bytes (`design/manikya.md`).
    let bytes = static_table_bytes();
    assert_eq!(bytes, STATIC_TABLE_BYTES);
    assert!(
        bytes < 20_480,
        "static theme tables exceeded the 20 KiB budget: {bytes} bytes"
    );
}
