#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Golden parity and manifest-digest checks for `srx-xtask` (`Checkpoint 0C`).

use srx_xtask::sha256::sha256_hex;
use srx_xtask::tdd::{is_trust_sensitive_path, verify_binary_digest_against_bootstrap_manifest};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if i + 1 < input.len() {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

#[test]
fn xtask_trust_sensitive_path_matches_shared_golden_fixture() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(".srx")
        .join("bootstrap-protected-paths.golden");
    let raw = fs::read_to_string(&fixture)
        .unwrap_or_else(|e| panic!("read golden fixture '{}': {e}", fixture.display()));
    let mut count = 0usize;
    for (line_no, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (label, rel_path) = trimmed
            .split_once(' ')
            .unwrap_or_else(|| panic!("invalid golden line {}: {trimmed:?}", line_no + 1));
        let expected = match label {
            "protected" => true,
            "safe" => false,
            other => panic!("unknown label '{other}' at line {}", line_no + 1),
        };
        assert_eq!(
            is_trust_sensitive_path(rel_path),
            expected,
            "parity mismatch at line {}: {rel_path:?}",
            line_no + 1
        );
        count += 1;
    }
    assert!(count >= 40, "expected >= 40 golden vectors, got {count}");
}

#[test]
fn verify_binary_digest_checks_manifest_and_rejects_tampering() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-xtask-bm-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let bin_path = dir.join("srx-verify");
    let bin_bytes = b"mock-srx-verify-binary";
    fs::write(&bin_path, bin_bytes).unwrap_or_else(|e| panic!("write bin: {e}"));
    let good_sha = sha256_hex(bin_bytes);

    let stmt = format!(
        "{{\"predicate\":{{\"binaries\":[{{\"name\":\"srx-verify\",\"sha256_hex\":\"{good_sha}\",\"size_bytes\":{}}}]}}}}",
        bin_bytes.len()
    );
    let manifest_json = format!("{{\"payload\":\"{}\"}}", encode_b64(stmt.as_bytes()));
    let manifest_path = dir.join("bootstrap-manifest.dsse.json");
    fs::write(&manifest_path, manifest_json.as_bytes())
        .unwrap_or_else(|e| panic!("write manifest: {e}"));

    assert!(
        verify_binary_digest_against_bootstrap_manifest(&manifest_path, "srx-verify", &bin_path)
            .is_ok()
    );
    assert!(
        verify_binary_digest_against_bootstrap_manifest(&manifest_path, "srx-flow", &bin_path)
            .is_err()
    );

    fs::write(&bin_path, b"tampered-binary").unwrap_or_else(|e| panic!("tamper: {e}"));
    assert!(
        verify_binary_digest_against_bootstrap_manifest(&manifest_path, "srx-verify", &bin_path)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}
