//! PATH hit, PATH miss, and caller-path refuse tests.

use srx_lsp::{CALLER_PATH_REFUSED, PATH_MISS, discover_path_server_in, refuse_caller_command};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-lsp-path-{tag}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

#[test]
fn path_hit_finds_language_server() {
    let dir = temp_dir("hit");
    let bin = dir.join("rust-analyzer");
    fs::write(&bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write: {e}"));
    let mut perms = fs::metadata(&bin)
        .unwrap_or_else(|e| panic!("meta: {e}"))
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&bin, perms).unwrap_or_else(|e| panic!("chmod: {e}"));
    let path = discover_path_server_in("rust", Some(dir.as_os_str()))
        .unwrap_or_else(|e| panic!("PATH hit: {e}"));
    assert_eq!(path, bin);
}

#[test]
fn path_miss_returns_daily_loop_sentence() {
    let dir = temp_dir("miss");
    let err = match discover_path_server_in("rust", Some(dir.as_os_str())) {
        Ok(_) => panic!("PATH miss must fail closed"),
        Err(err) => err,
    };
    assert_eq!(err, PATH_MISS);
}

#[test]
fn caller_supplied_language_server_path_is_refused() {
    let err = match refuse_caller_command("/usr/bin/rust-analyzer", &[]) {
        Ok(_) => panic!("caller path must fail closed"),
        Err(err) => err,
    };
    assert_eq!(err, CALLER_PATH_REFUSED);
    let err = match refuse_caller_command("", &["--stdio".to_owned()]) {
        Ok(_) => panic!("caller args must fail closed"),
        Err(err) => err,
    };
    assert_eq!(err, CALLER_PATH_REFUSED);
    refuse_caller_command("", &[]).unwrap_or_else(|e| panic!("empty caller path: {e}"));
}
