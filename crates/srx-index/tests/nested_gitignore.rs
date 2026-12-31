// Nested .gitignore semantics for the code index walk.
//
// Git applies a `.gitignore` to its own folder and every folder below it.
// A deeper file wins over a shallower one. A negation (`!`) can re-include a
// file, but it cannot bring back a file under a folder that is already
// excluded. These tests prove the matcher follows those rules, and an oracle
// test compares the matcher against `git check-ignore` on a generated tree.

use srx_index::{GitignoreMatcher, is_excluded_index_path};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_root(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!(
        "srx-index-nested-{tag}-{}-{stamp}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir root");
    p
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).expect("mkdir parent");
    }
    std::fs::write(&p, body).expect("write file");
}

// Load the matcher for a whole tree the same way the walk does: the root
// `.gitignore` plus `.git/info/exclude`, then each subfolder `.gitignore`.
fn build_matcher(root: &Path) -> GitignoreMatcher {
    let mut m = GitignoreMatcher::load_root_gitignore(root);
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let child = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == ".git" {
                continue;
            }
            if child.is_dir() {
                if let Ok(rel) = child.strip_prefix(root) {
                    let dir_rel: Vec<String> = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect();
                    let dir_rel = dir_rel.join("/");
                    if !dir_rel.is_empty() {
                        m.add_dir_gitignore(&child, &dir_rel);
                    }
                }
                stack.push(child);
            }
        }
    }
    m
}

// A file is ignored if any ancestor directory is ignored (git never descends
// into an excluded folder), otherwise the file's own match decides.
fn mine_ignores(m: &GitignoreMatcher, rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    for i in 1..parts.len() {
        let dir = parts[..i].join("/");
        if m.is_ignored(&dir, true) {
            return true;
        }
    }
    m.is_ignored(rel, false)
}

fn git_ignored_set(root: &Path, paths: &[String]) -> BTreeSet<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .args(["-c", "core.excludesFile=/dev/null", "check-ignore", "--"])
        .args(paths);
    let out = cmd.output().expect("git check-ignore");
    let code = out.status.code().unwrap_or(-1);
    assert!(
        code == 0 || code == 1,
        "git check-ignore error (code {code}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

#[test]
fn oracle_matches_git_check_ignore() {
    let root = temp_root("oracle");

    write_file(
        &root,
        ".gitignore",
        "# comment line\n\n*.log\n*.tmp\n/build\ndist/\n**/cache\ndoc?.txt\n",
    );
    write_file(&root, "a/.gitignore", "*.o\n!keep.o\nlocal-only.txt\n");
    write_file(&root, "a/b/.gitignore", "/secret.txt\n*.bak\n");

    // Initialize the repo first so `.git/info/exclude` exists for the oracle.
    let init = Command::new("git")
        .args(["-c", "init.defaultBranch=main", "init", "-q"])
        .current_dir(&root)
        .output()
        .expect("git init");
    assert!(init.status.success(), "git init failed");
    // `.git/info/exclude` must apply at the lowest precedence.
    write_file(&root, ".git/info/exclude", "*.orig\n");

    let dirs = [
        "", "a", "a/b", "a/b/c", "x", "x/y", "src", "build", "dist", "a/cache", "x/cache",
    ];
    let mut paths: Vec<String> = Vec::new();
    for d in dirs {
        let prefix = if d.is_empty() {
            String::new()
        } else {
            format!("{d}/")
        };
        for i in 0..8 {
            for ext in ["rs", "log", "tmp", "orig"] {
                let rel = format!("{prefix}file{i}.{ext}");
                write_file(&root, &rel, "x\n");
                paths.push(rel);
            }
        }
        for name in [
            "item.o",
            "keep.o",
            "note.bak",
            "doc1.txt",
            "doc12.txt",
            "data.txt",
            "local-only.txt",
            "secret.txt",
        ] {
            let rel = format!("{prefix}{name}");
            write_file(&root, &rel, "x\n");
            paths.push(rel);
        }
    }

    assert!(paths.len() >= 200, "need 200+ paths, got {}", paths.len());

    // Mandatory exclusions make the matcher intentionally stricter than git.
    // None of the generated names hit them; filter to be safe.
    let paths: Vec<String> = paths
        .into_iter()
        .filter(|p| !is_excluded_index_path(p))
        .collect();

    let git_set = git_ignored_set(&root, &paths);
    let matcher = build_matcher(&root);

    let mut diffs: Vec<String> = Vec::new();
    for p in &paths {
        let git = git_set.contains(p);
        let mine = mine_ignores(&matcher, p);
        if git != mine {
            diffs.push(format!("{p}: git={git} mine={mine}"));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        diffs.is_empty(),
        "matcher disagrees with git on {} of {} paths:\n{}",
        diffs.len(),
        paths.len(),
        diffs.join("\n")
    );
}

#[test]
fn deeper_gitignore_overrides_shallower() {
    // Root ignores every `.log`; a nested file re-includes `keep.log`.
    let mut m = GitignoreMatcher::new();
    m.add_gitignore("", "*.log\n");
    m.add_gitignore("pkg", "!keep.log\n");
    assert!(m.is_ignored("pkg/other.log", false));
    assert!(!m.is_ignored("pkg/keep.log", false));
    // The negation is scoped to `pkg`; a sibling folder is unaffected.
    assert!(m.is_ignored("lib/keep.log", false));
}

#[test]
fn nested_negation_reincludes_file() {
    let mut m = GitignoreMatcher::new();
    m.add_gitignore("", "build/\n");
    m.add_gitignore("pkg", "dist/\n!important.txt\n");
    assert!(m.is_ignored("pkg/dist", true));
    assert!(!m.is_ignored("pkg/important.txt", false));
}

#[test]
fn negation_cannot_resurrect_under_ignored_dir() {
    // Git never descends into an excluded folder, so a deeper negation has no
    // effect. The walk prunes the folder; `mine_ignores` models that rule.
    let root = temp_root("resurrect");
    write_file(&root, "pkg/.gitignore", "dist/\n!dist/keep.txt\n");
    write_file(&root, "pkg/dist/keep.txt", "x\n");
    write_file(&root, "pkg/dist/other.txt", "x\n");
    let m = build_matcher(&root);
    assert!(m.is_ignored("pkg/dist", true));
    assert!(mine_ignores(&m, "pkg/dist/keep.txt"));
    assert!(mine_ignores(&m, "pkg/dist/other.txt"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn anchored_pattern_is_scoped_to_its_folder() {
    let mut m = GitignoreMatcher::new();
    m.add_gitignore("a/b", "/secret.txt\n");
    // Anchored to `a/b`: only the direct child matches.
    assert!(m.is_ignored("a/b/secret.txt", false));
    assert!(!m.is_ignored("a/b/c/secret.txt", false));
    assert!(!m.is_ignored("secret.txt", false));
}

#[test]
fn dir_only_pattern_matches_directories() {
    let mut m = GitignoreMatcher::new();
    m.add_gitignore("", "node/\n");
    assert!(m.is_ignored("node", true));
    // A file with the same name is not matched by a directory-only pattern.
    assert!(!m.is_ignored("node", false));
}

#[test]
fn mandatory_exclusions_beat_nested_negation() {
    // A nested `.gitignore` must never re-include a secret. The mandatory
    // exclusion wins over any negation at any depth.
    let mut m = GitignoreMatcher::new();
    m.add_gitignore("", "");
    m.add_gitignore("sub", "!.env\n!*.pem\n!id_rsa\n");
    assert!(m.is_ignored(".env", false));
    assert!(m.is_ignored("sub/.env", false));
    assert!(m.is_ignored("sub/server.pem", false));
    assert!(m.is_ignored("sub/id_rsa", false));
}
