#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! One table test over `srx` commands that resolve a daemon state directory. It
//! proves that the global `--state-dir` flag, placed before the subcommand,
//! reaches each command in the table. `dag` and `web` are not in the table,
//! because their output does not name the directory.
//!
//! Old code dropped the global flag for these commands. The command then used
//! the default directory, so this test fails on old code.
//!
//! A new command that reads a state directory must get a row in `cases`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn srx_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_srx"))
}

fn unique_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-sdglobal-{nanos}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// 64 hex characters. The daemon never validates it, because the client cannot
/// connect to the absent socket first.
const DUMMY_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[cfg(unix)]
#[test]
fn global_state_dir_flag_reaches_every_command() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root()?;
    let home = root.join("home");
    let xdg = home.join("xdg");
    fs::create_dir_all(&xdg)?;
    let target = root.join("target-state");
    fs::create_dir_all(&target)?;
    let model = root.join("model.gguf");
    fs::write(&model, b"gguf")?;
    let bundle = root.join("bundle.policy");
    fs::write(&bundle, b"dummy")?;

    let target_s = target.to_string_lossy().to_string();
    let model_s = model.to_string_lossy().to_string();
    let bundle_s = bundle.to_string_lossy().to_string();
    let default_dir = xdg.join("srx/daemon").to_string_lossy().to_string();
    let uuid = "11111111-1111-1111-1111-111111111111";

    let cases: Vec<(&str, Vec<String>)> = vec![
        ("llm status", vec!["llm".into(), "status".into()]),
        (
            "llm pool status",
            vec!["llm".into(), "pool".into(), "status".into()],
        ),
        (
            "llm rollback",
            vec!["llm".into(), "rollback".into(), "--to-interop".into()],
        ),
        (
            "wakeup list",
            vec![
                "wakeup".into(),
                "list".into(),
                "--workspace-id".into(),
                "ws1".into(),
            ],
        ),
        (
            "wakeup upsert",
            vec![
                "wakeup".into(),
                "upsert".into(),
                "--workspace-id".into(),
                "ws1".into(),
                "--task-id".into(),
                "t1".into(),
                "--trigger-kind".into(),
                "manual".into(),
                "--predicate-jcs".into(),
                "{}".into(),
            ],
        ),
        (
            "autopilot explain",
            vec!["autopilot".into(), "explain".into(), uuid.into()],
        ),
        (
            "env list",
            vec![
                "env".into(),
                "list".into(),
                "--workspace-id".into(),
                "ws1".into(),
            ],
        ),
        ("plan list", vec!["plan".into(), "list".into()]),
        (
            "plan create",
            vec!["plan".into(), "create".into(), "T-1".into(), "hi".into()],
        ),
        (
            "model import",
            vec!["model".into(), "import".into(), model_s.clone()],
        ),
        (
            "route explain",
            vec![
                "route".into(),
                "explain".into(),
                "--intent".into(),
                "quick".into(),
                "--egress".into(),
                "airgap".into(),
            ],
        ),
        (
            "policy reload",
            vec![
                "policy".into(),
                "reload".into(),
                "--bundle".into(),
                bundle_s.clone(),
                "--sha256".into(),
                DUMMY_SHA256.into(),
            ],
        ),
        ("fork", vec!["fork".into(), "sess-1".into()]),
        ("review", vec!["review".into()]),
        ("status", vec!["status".into(), "--json".into()]),
        ("up", vec!["up".into(), "--dry-run".into(), "--json".into()]),
        ("connect", vec!["connect".into(), "--json".into()]),
    ];

    for (label, args) in &cases {
        let mut full = vec!["--state-dir".to_string(), target_s.clone()];
        full.extend(args.iter().cloned());
        let out = Command::new(srx_bin())
            .args(&full)
            .env("HOME", &home)
            .env("XDG_STATE_HOME", &xdg)
            .output()?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains(&target_s),
            "command `{label}` dropped the global --state-dir flag; output did not name {target_s}:\n{combined}"
        );
        assert!(
            !combined.contains(&default_dir),
            "command `{label}` fell back to the default state directory {default_dir}:\n{combined}"
        );
    }

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
