use srx_flow::config::{default_host_config_in_memory, load_host_config, resolve_repo_arg};
use srx_flow::disk::{
    collect_disk_report, format_bytes, format_disk_report_human, format_disk_report_json,
    managed_orphan_scan_roots,
};
use srx_flow::doors::{
    CANONICAL_HOOKS_PATH, CANONICAL_RULE_PATH, RUNTIME_COUNT, check_doors, list_doors, render_doors,
};
use srx_flow::fragment::fold_changelog_fragments;
use srx_flow::guard::{
    check_commit_env, check_pre_push, check_ref_transaction, eval_hook_guard_with_room_a,
    format_guard_output, parse_hook_payload_full, run_doctor_checked, run_doctor_fix,
};
use srx_flow::issue::{
    CiState, CommentMode, DEFAULT_STALE_CLAIM_HOURS, FetchOptions, ci_status, claim_issue,
    close_issue, comment_issue, fetch_issue_for_intake, fetch_issues_with_opts,
    intake_report_to_json, validate_intake_json,
};
use srx_flow::json::JsonValue;
use srx_flow::pr::{MAX_PR_DIFF_BYTES, inspect_pr, review_pr};
use srx_flow::queue::{
    check_dependency_lane, enqueue, promote_execute, promote_manifest, stage_push, status_summary,
    step_queue,
};
use srx_flow::reaper::{
    count_unmanaged_worktrees, format_reap_summary_human, format_reap_summary_json,
    resolve_reaper_mode, run_reap,
};
use srx_flow::recast::{
    RecastVerifyError, RecastVerifyOptions, format_verify_report_human, format_verify_report_json,
    verify_recast,
};
use srx_flow::report::{
    MAX_INPUT_BYTES, file_report, prepare_report, report_schema, validate_report, validated_to_json,
};
use srx_flow::slots::{SlotAcquireOptions, run_slot_cargo, run_slots_benchmark};
use srx_flow::worktree::{
    clean_orphaned_targets, cleanup_worktree, list_worktrees, repo_prefix_for,
    restore_ghost_worktree, start_worktree, sweep_worktrees,
};
use srx_flow::xtask::run_xtask;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal as _, Read as _};
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!("srx-flow — Coordinate persistent worktrees, Refinery queue, and commit checks.");
    println!();
    println!("Usage:");
    println!("  srx-flow start <slug> [--base <ref>] [--branch] [--owner <id>] [--repo <path>]");
    println!("  srx-flow list [--repo <path>]");
    println!("  srx-flow cleanup <slug> [--archive-ghost] [--force] [--repo <path>]");
    println!("  srx-flow sweep [--max-age-hours <n>] [--base <ref>] [--repo <path>]");
    println!("  srx-flow enqueue <slug> [--target <ref>] [--repo <path>]");
    println!("  srx-flow status [--max-batch <n>] [--repo <path>]");
    println!(
        "  srx-flow step [--max-batch <n>] [--max-bisect-depth <n>] [--verify-cmd <cmd>] [--dry-run] [--repo <path>]"
    );
    println!("  srx-flow fold-changelog [--dry-run] [--repo <path>]");
    println!("  srx-flow check-deps [--base <ref>] [--require-deny] [--repo <path>]");
    println!("  srx-flow stage-push [--repo <path>]");
    println!("  srx-flow promote [--json] [--repo <path>]");
    println!(
        "  srx-flow promote-execute [--message <text>] [--sign-off <trailer>] [--repo <path>]"
    );
    println!("  srx-flow agents <render|check|list> [--dry-run] [--repo <path>]  (alias: doors)");
    println!(
        "  srx-flow bootstrap <status|verify|promote-slot|recover-n2|freeze> [--home <dir>] [--repo <path>]"
    );
    println!(
        "  srx-flow report prepare <bug|feature> [--surface <name>] [--crate <name>] [--repo <path>]"
    );
    println!("  srx-flow report schema <bug|feature>");
    println!("  srx-flow report validate [--file <path>] [--dry-run] [--json] [--repo <path>]");
    println!(
        "  srx-flow report file [--file <path>] --confirm-body-sha256 <64-hex> [--target-repo <owner/name>] [--offline-out <path>] [--repo <path>]"
    );
    println!(
        "  srx-flow issue fetch [--issue <n>]... [--label <name>]... [--type <Bug|Feature>] [--include-claimed] [--include-clarify] [--stale-hours <n>] [--target-repo <owner/name>] [--json] [--repo <path>]"
    );
    println!(
        "  srx-flow issue validate-intake [--issue <n> | --file <path>] [--profile <sharbh|prangri|shulni|mandrh>] [--target-repo <owner/name>] [--json] [--repo <id|path>]"
    );
    println!(
        "  srx-flow issue claim <n> [--assignee <login>] [--reclaim] [--target-repo <owner/name>] [--repo <path>]"
    );
    println!(
        "  srx-flow issue comment <n> --body <text> [--clarify|--blocked|--decision] [--target-repo <owner/name>] [--repo <path>]"
    );
    println!(
        "  srx-flow issue ci-status [--commit <ref>] [--target-repo <owner/name>] [--json] [--repo <path>]"
    );
    println!(
        "  srx-flow issue close <n> --class <class> --summary <text> [--commit <ref>] [--target-repo <owner/name>] [--repo <path>]"
    );
    println!(
        "  srx-flow pr inspect <n> [--diff] [--max-diff-bytes <n>] [--target-repo <owner/name>] [--repo <path>]"
    );
    println!(
        "  srx-flow pr review <n> --event <approve|request-changes|comment> --head-sha <40-hex> (--body <text> | --body-file <path>) [--target-repo <owner/name>] [--repo <path>]"
    );
    println!(
        "  srx-flow recast verify --bundle <path> [--room-a-dir <path>] [--copy-to <plan/recast/key> --confirm-spec-sha256 <64-hex>] [--json] [--repo <id|path>]"
    );
    println!(
        "  srx-flow hook-guard [--runtime antigravity|claude|codex|cursor|gemini|grok|generic] [--target <path>] [--command <text>] [--session <id>] [--guard-primary] [--repo <path>]"
    );
    println!("  srx-flow check-commit [--require-worktree] [--repo <path>]");
    println!("  srx-flow check-push [--repo <path>]");
    println!("  srx-flow check-ref-tx <prepared|committed|aborted>");
    println!("  srx-flow disk report [--json] [--repo <id|path>]");
    println!(
        "  srx-flow cargo [--repo <id|path>] [--full-debug] [--wait <sec> | --no-wait] [--] <cargo args...>"
    );
    println!("  srx-flow slots benchmark [--repo <id|path>]");
    println!("  srx-flow xtask [--repo <id|path>] [--rebuild] [--] <xtask args...>");
    println!("  srx-flow reap [--mode <audit|tier1|tier2|enforce>] [--json]");
    println!("  srx-flow restore <slug> [--ref <ghost-ref>] [--repo <id|path>]");
    println!("  srx-flow clean-orphans [--dry-run] [--repo <id|path>]");
    println!("  srx-flow doctor [--fix] [--repo <id|path>]");
    println!();
    println!(
        "All --repo flags accept a host-configured repository id (sharbh, shulni, prangri, mandrh) or a filesystem path."
    );
}

fn default_repo() -> Result<PathBuf, String> {
    env::current_dir().map_err(|e| format!("failed to read current directory: {e}"))
}

fn resolve_repo_flag(raw: &str) -> Result<PathBuf, String> {
    let host_cfg = load_host_config().ok().flatten();
    resolve_repo_arg(raw, host_cfg.as_ref())
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_help();
        return ExitCode::FAILURE;
    };
    let rest = &args[1..];
    match dispatch(cmd, rest) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cmd: &str, args: &[String]) -> Result<ExitCode, String> {
    match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        "-V" | "--version" => {
            println!("srx-flow {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        "start" => {
            let mut repo = default_repo()?;
            let mut slug: Option<String> = None;
            let mut base = "origin/main".to_owned();
            let mut branch_mode = false;
            let mut owner: Option<String> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--base" => base = next_val(args, &mut i, "--base")?.to_owned(),
                    "--branch" => branch_mode = true,
                    "--owner" => owner = Some(next_val(args, &mut i, "--owner")?.to_owned()),
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => slug = Some(pos.to_owned()),
                }
                i += 1;
            }
            let s = slug.ok_or_else(|| "missing <slug>".to_owned())?;
            let path = start_worktree(&repo, &s, &base, branch_mode, owner.as_deref())?;
            warn_unmanaged_count();
            println!("{}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        "list" => {
            let mut repo = default_repo()?;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            for wt in list_worktrees(&repo)? {
                let state = if wt.dirty { "dirty" } else { "clean" };
                let slug = wt.slug.as_deref().unwrap_or("-");
                let owner = wt.owner.as_deref().unwrap_or("-");
                println!(
                    "{} | {} | {} | {} | owner={} | {}",
                    wt.path.display(),
                    wt.branch,
                    &wt.head_oid[..wt.head_oid.len().min(10)],
                    state,
                    owner,
                    slug
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        "cleanup" => {
            let mut repo = default_repo()?;
            let mut slug: Option<String> = None;
            let mut force = false;
            let mut archive_ghost = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--force" => force = true,
                    "--archive-ghost" => archive_ghost = true,
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => slug = Some(pos.to_owned()),
                }
                i += 1;
            }
            let s = slug.ok_or_else(|| "missing <slug>".to_owned())?;
            match cleanup_worktree(&repo, &s, force, archive_ghost)? {
                Some(ghost) => println!("OK: archived {ghost} and removed worktree {s}"),
                None => println!("OK: removed worktree {s}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        "sweep" => {
            let mut repo = default_repo()?;
            let mut max_age_hours = 72u64;
            let mut base = "origin/main".to_owned();
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--base" => base = next_val(args, &mut i, "--base")?.to_owned(),
                    "--max-age-hours" => {
                        let raw = next_val(args, &mut i, "--max-age-hours")?;
                        max_age_hours = raw
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --max-age-hours: {raw}"))?;
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let removed = sweep_worktrees(&repo, max_age_hours, &base)?;
            println!("OK: swept {} worktree(s)", removed.len());
            Ok(ExitCode::SUCCESS)
        }
        "enqueue" => {
            let mut repo = default_repo()?;
            let mut slug: Option<String> = None;
            let mut target = "origin/main".to_owned();
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--target" => target = next_val(args, &mut i, "--target")?.to_owned(),
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => slug = Some(pos.to_owned()),
                }
                i += 1;
            }
            let s = slug.ok_or_else(|| "missing <slug>".to_owned())?;
            let row = enqueue(&repo, &s, &target)?;
            println!(
                "OK: queued #{} slug={} head={} target={}",
                row.queue_id,
                row.slug,
                &row.head_oid[..row.head_oid.len().min(10)],
                row.target_branch
            );
            Ok(ExitCode::SUCCESS)
        }
        "status" => {
            let mut repo = default_repo()?;
            let mut max_batch = 1usize;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--max-batch" => {
                        let raw = next_val(args, &mut i, "--max-batch")?;
                        max_batch = raw
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --max-batch: {raw}"))?;
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            println!("{}", status_summary(&repo, max_batch)?);
            warn_unmanaged_count();
            Ok(ExitCode::SUCCESS)
        }
        "step" => {
            let mut repo = default_repo()?;
            let mut max_batch = 1usize;
            let mut max_bisect_depth = 4u8;
            let mut verify_cmd: Option<String> = None;
            let mut dry_run = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--max-batch" => {
                        let raw = next_val(args, &mut i, "--max-batch")?;
                        max_batch = raw
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --max-batch: {raw}"))?;
                    }
                    "--max-bisect-depth" => {
                        let raw = next_val(args, &mut i, "--max-bisect-depth")?;
                        max_bisect_depth = raw
                            .parse::<u8>()
                            .map_err(|_| format!("invalid --max-bisect-depth: {raw}"))?;
                    }
                    "--verify-cmd" => {
                        verify_cmd = Some(next_val(args, &mut i, "--verify-cmd")?.to_owned());
                    }
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let report = step_queue(
                &repo,
                max_batch,
                max_bisect_depth,
                dry_run,
                verify_cmd.as_deref(),
            )?;
            println!(
                "OK: batch={} claimed={} landed={} rejected={} conflicts={} attribution={} dry_run={} advanced_to={}",
                report.batch_id,
                report.claimed.len(),
                report.landed.len(),
                report.rejected.len(),
                report.conflicts.len(),
                report.attribution,
                report.dry_run,
                report.advanced_to.as_deref().unwrap_or("-")
            );
            Ok(ExitCode::SUCCESS)
        }
        "fold-changelog" => {
            let mut repo = default_repo()?;
            let mut dry_run = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let report = fold_changelog_fragments(&repo, dry_run)?;
            println!(
                "OK: fragments_folded={} bullets_added={} files_removed={} dry_run={dry_run}",
                report.fragments_folded, report.bullets_added, report.files_removed
            );
            Ok(ExitCode::SUCCESS)
        }
        "check-deps" => {
            let mut repo = default_repo()?;
            let mut base = "origin/main".to_owned();
            let mut require_deny = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--base" => base = next_val(args, &mut i, "--base")?.to_owned(),
                    "--require-deny" => require_deny = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            match check_dependency_lane(&repo, &base, require_deny) {
                Ok(msg) => {
                    println!("OK: {msg}");
                    Ok(ExitCode::SUCCESS)
                }
                Err(attr) => Err(format!("dependency check failed ({attr})")),
            }
        }
        "stage-push" => {
            let mut repo = default_repo()?;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let tip = stage_push(&repo)?;
            println!("OK: staged refs/heads/refinery/verified at {tip}");
            Ok(ExitCode::SUCCESS)
        }
        "promote" => {
            let mut repo = default_repo()?;
            let mut json = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--json" => json = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            println!("{}", promote_manifest(&repo, json)?);
            Ok(ExitCode::SUCCESS)
        }
        "promote-execute" => {
            let mut repo = default_repo()?;
            let mut message: Option<String> = None;
            let mut sign_off: Option<String> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--message" => message = Some(next_val(args, &mut i, "--message")?.to_owned()),
                    "--sign-off" => {
                        sign_off = Some(next_val(args, &mut i, "--sign-off")?.to_owned());
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let promoted = promote_execute(&repo, message.as_deref(), sign_off.as_deref())?;
            println!("OK: promoted {promoted} to refs/heads/main");
            Ok(ExitCode::SUCCESS)
        }
        "agents" | "doors" => dispatch_doors(args),
        "bootstrap" => dispatch_bootstrap(args),
        "report" => dispatch_report(args),
        "issue" => dispatch_issue(args),
        "pr" => dispatch_pr(args),
        "recast" => dispatch_recast(args),
        "hook-guard" => {
            let mut repo = default_repo()?;
            let mut runtime = "antigravity".to_owned();
            let mut target: Option<PathBuf> = None;
            let mut command_text: Option<String> = None;
            let mut session: Option<String> = None;
            let mut guard_primary = env::var("SRX_FLOW_GUARD").ok().as_deref() == Some("1");
            let room_a_dir = env::var_os("SRX_ROOM_A_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--runtime" => runtime = next_val(args, &mut i, "--runtime")?.to_owned(),
                    "--target" => target = Some(PathBuf::from(next_val(args, &mut i, "--target")?)),
                    "--command" => {
                        command_text = Some(next_val(args, &mut i, "--command")?.to_owned());
                    }
                    "--session" => session = Some(next_val(args, &mut i, "--session")?.to_owned()),
                    "--guard-primary" => guard_primary = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            if (target.is_none() || command_text.is_none() || session.is_none())
                && let Some(payload) = read_hook_stdin_if_piped()?
            {
                let parsed = parse_hook_payload_full(&payload);
                if target.is_none() {
                    target = parsed.target;
                }
                if command_text.is_none() {
                    command_text = parsed.command;
                }
                if session.is_none() {
                    session = parsed.session;
                }
            }
            let decision = eval_hook_guard_with_room_a(
                &repo,
                target.as_deref(),
                command_text.as_deref(),
                session.as_deref(),
                guard_primary,
                room_a_dir.as_deref(),
            );
            if let srx_flow::guard::GuardDecision::Warn { ref message } = decision {
                eprintln!("WARN: {message}");
            }
            let (code, output) = format_guard_output(&runtime, &decision);
            if !output.is_empty() {
                if code == 0 || runtime == "grok" || runtime == "cursor" {
                    println!("{output}");
                } else {
                    eprintln!("{output}");
                }
            }
            if code == 0 {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(code as u8))
            }
        }
        "check-commit" => {
            let mut repo = default_repo()?;
            let mut require_worktree = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--require-worktree" => require_worktree = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            check_commit_env(&repo, require_worktree)?;
            println!("OK: commit environment clean");
            Ok(ExitCode::SUCCESS)
        }
        "check-push" => {
            let mut repo = default_repo()?;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let stdin_text = read_capped_stdin(MAX_INPUT_BYTES, "hook stdin")?;
            check_pre_push(&repo, &stdin_text)?;
            Ok(ExitCode::SUCCESS)
        }
        "check-ref-tx" => {
            let phase = args.first().ok_or_else(|| {
                "missing phase argument: prepared, committed, or aborted".to_owned()
            })?;
            if args.len() > 1 {
                return Err(format!("unknown argument: {}", args[1]));
            }
            let stdin_text = read_capped_stdin(MAX_INPUT_BYTES, "hook stdin")?;
            check_ref_transaction(phase, &stdin_text)?;
            Ok(ExitCode::SUCCESS)
        }
        "disk" => dispatch_disk(args),
        "cargo" => dispatch_cargo(args),
        "slots" => dispatch_slots(args),
        "xtask" => dispatch_xtask(args),
        "reap" => dispatch_reap(args),
        "restore" => dispatch_restore(args),
        "clean-orphans" => {
            let mut explicit_repo: Option<PathBuf> = None;
            let mut dry_run = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => {
                        explicit_repo = Some(resolve_repo_flag(next_val(args, &mut i, "--repo")?)?);
                    }
                    "--dry-run" => dry_run = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let host_cfg = load_host_config()?.unwrap_or_else(default_host_config_in_memory);
            let (mut roots, managed_dirs, skip_dirs) = managed_orphan_scan_roots(&host_cfg);
            if let Some(repo) = explicit_repo {
                roots = vec![repo];
            }
            let (targets, total_bytes) =
                clean_orphaned_targets(&roots, &managed_dirs, &skip_dirs, dry_run)?;
            let verb = if dry_run { "would remove" } else { "removed" };
            for t in &targets {
                println!("{} {} ({})", verb, t.path.display(), format_bytes(t.bytes));
            }
            println!(
                "OK: {} {} orphan target(s) ({})",
                verb,
                targets.len(),
                format_bytes(total_bytes)
            );
            Ok(ExitCode::SUCCESS)
        }
        "doctor" => {
            let mut repo = default_repo()?;
            let mut fix = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
                    "--fix" => fix = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let (out, ok) = if fix {
                run_doctor_fix(&repo)
            } else {
                run_doctor_checked(&repo)
            };
            println!("{out}");
            if ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
const fn unix_o_nonblock() -> i32 {
    0x0800
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const fn unix_o_nonblock() -> i32 {
    0
}

fn read_hook_stdin_if_piped() -> Result<Option<String>, String> {
    if io::stdin().is_terminal() {
        return Ok(None);
    }
    let text = read_capped_stdin(MAX_INPUT_BYTES, "hook stdin")?;
    if text.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

fn read_capped_stdin(max_bytes: usize, label: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    io::stdin()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} exceeds MAX_INPUT_BYTES ({max_bytes})"));
    }
    String::from_utf8(buf).map_err(|e| format!("{label} is not valid UTF-8: {e}"))
}

fn read_input_json(file: Option<&PathBuf>) -> Result<String, String> {
    if let Some(path) = file {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "input path {} must be a regular non-symlink file",
                path.display()
            ));
        }
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock())
                .open(path)
                .map_err(|e| format!("failed to open {}: {e}", path.display()))?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if !opened_meta.file_type().is_file() {
            return Err(format!(
                "input path {} must be a regular non-symlink file",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(format!(
                    "input path {} changed between stat and open",
                    path.display()
                ));
            }
        }
        if opened_meta.len() > MAX_INPUT_BYTES as u64 {
            return Err(format!(
                "report JSON exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})"
            ));
        }
        let mut buf = Vec::new();
        let cap = (MAX_INPUT_BYTES as u64).saturating_add(1);
        file.take(cap)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if buf.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "report JSON exceeds MAX_INPUT_BYTES ({MAX_INPUT_BYTES})"
            ));
        }
        String::from_utf8(buf)
            .map_err(|e| format!("failed to decode {} as UTF-8: {e}", path.display()))
    } else {
        read_capped_stdin(MAX_INPUT_BYTES, "report stdin")
    }
}

fn dispatch_cargo(args: &[String]) -> Result<ExitCode, String> {
    let mut repo = default_repo()?;
    let host_cfg = load_host_config()?.unwrap_or_else(default_host_config_in_memory);
    let mut opts = SlotAcquireOptions::from_config(&host_cfg);
    let mut full_debug = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
            "--full-debug" => full_debug = true,
            "--no-wait" => opts.no_wait = true,
            "--wait" => {
                let raw = next_val(args, &mut i, "--wait")?;
                opts.wait_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --wait seconds: {raw}"))?;
            }
            "--" => {
                i += 1;
                break;
            }
            _ => break,
        }
        i += 1;
    }
    let cargo_args = &args[i..];
    let code = run_slot_cargo(&host_cfg, &repo, cargo_args, full_debug, opts)?;
    Ok(ExitCode::from(code as u8))
}

fn dispatch_slots(args: &[String]) -> Result<ExitCode, String> {
    let sub = args
        .first()
        .ok_or_else(|| "missing slots subcommand: benchmark".to_owned())?;
    if sub != "benchmark" {
        return Err(format!("unknown slots subcommand: {sub}"));
    }
    let mut repo = default_repo()?;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    println!("{}", run_slots_benchmark(&repo)?);
    Ok(ExitCode::SUCCESS)
}

fn dispatch_xtask(args: &[String]) -> Result<ExitCode, String> {
    let mut repo = default_repo()?;
    let mut rebuild = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
            "--rebuild" => rebuild = true,
            "--" => {
                i += 1;
                break;
            }
            _ => break,
        }
        i += 1;
    }
    let xtask_args = &args[i..];
    let code = run_xtask(&repo, xtask_args, rebuild)?;
    Ok(ExitCode::from(code))
}

fn warn_unmanaged_count() {
    if let Ok(cfg) = load_host_config().map(|c| c.unwrap_or_else(default_host_config_in_memory)) {
        let count = count_unmanaged_worktrees(&cfg);
        if count > 0 {
            eprintln!(
                "WARN: {count} unmanaged external worktree dir(s) under {} (read-only; run `srx-flow disk report` for sizes).",
                cfg.worktree_root.display()
            );
        }
    }
}

fn dispatch_reap(args: &[String]) -> Result<ExitCode, String> {
    let mut mode_override: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => mode_override = Some(next_val(args, &mut i, "--mode")?.to_owned()),
            "--json" => as_json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let host_cfg = load_host_config()?.unwrap_or_else(default_host_config_in_memory);
    let mode = resolve_reaper_mode(&host_cfg, mode_override.as_deref())?;
    let summary = run_reap(&host_cfg, mode)?;
    if as_json {
        print!("{}", format_reap_summary_json(&summary));
    } else {
        println!("{}", format_reap_summary_human(&summary));
    }
    warn_unmanaged_count();
    if summary.floor_breached {
        #[cfg(target_os = "macos")]
        eprintln!(
            "HINT: check APFS local snapshots with `tmutil listlocalsnapshots /` if free space did not rise."
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn dispatch_restore(args: &[String]) -> Result<ExitCode, String> {
    let mut repo = default_repo()?;
    let mut slug: Option<String> = None;
    let mut explicit_ref: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
            "--ref" => explicit_ref = Some(next_val(args, &mut i, "--ref")?.to_owned()),
            other if other.starts_with("--") => {
                return Err(format!("unknown argument: {other}"));
            }
            pos => slug = Some(pos.to_owned()),
        }
        i += 1;
    }
    let s = slug.ok_or_else(|| "missing <slug>".to_owned())?;
    let (dst, ghost_ref) = restore_ghost_worktree(&repo, &s, explicit_ref.as_deref())?;
    println!("OK: restored {ghost_ref} to {}", dst.display());
    Ok(ExitCode::SUCCESS)
}

fn dispatch_disk(args: &[String]) -> Result<ExitCode, String> {
    let sub = args
        .first()
        .ok_or_else(|| "missing disk subcommand: report".to_owned())?;
    if sub != "report" {
        return Err(format!("unknown disk subcommand: {sub}"));
    }
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--repo" => {
                let _ = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    let host_cfg = load_host_config()?.unwrap_or_else(default_host_config_in_memory);
    let report = collect_disk_report(&host_cfg)?;
    if as_json {
        print!("{}", format_disk_report_json(&report));
    } else {
        println!("{}", format_disk_report_human(&report));
    }
    if !report.unmanaged_worktrees.is_empty() {
        eprintln!(
            "WARN: {} unmanaged external worktree(s) hold {} outside the managed budget (read-only).",
            report.unmanaged_worktrees.len(),
            format_bytes(report.buckets.unmanaged_worktrees_bytes)
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn dispatch_bootstrap(args: &[String]) -> Result<ExitCode, String> {
    let sub = args.first().map(String::as_str).ok_or_else(|| {
        "bootstrap requires a subcommand: status|verify|promote-slot|recover-n2|freeze".to_owned()
    })?;
    let mut repo = default_repo()?;
    let mut home: Option<PathBuf> = None;
    let mut trust_root: Option<PathBuf> = None;
    let mut min_quorum: Option<u16> = None;
    let mut nonce_db: Option<PathBuf> = None;
    let mut kernel_db: Option<PathBuf> = None;
    let mut source_dir: Option<PathBuf> = None;
    let mut generation: Option<u64> = None;
    let mut trust_root_version: u64 = 1;
    let mut reason: Option<String> = None;
    let mut confirm_override = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
            "--home" => home = Some(PathBuf::from(next_val(args, &mut i, "--home")?)),
            "--trust-root" => {
                trust_root = Some(PathBuf::from(next_val(args, &mut i, "--trust-root")?));
            }
            "--min-quorum" => {
                let q = next_val(args, &mut i, "--min-quorum")?
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --min-quorum: {e}"))?;
                if q == 0 {
                    return Err("--min-quorum must be >= 1".to_owned());
                }
                min_quorum = Some(q);
            }
            "--nonce-db" => {
                nonce_db = Some(PathBuf::from(next_val(args, &mut i, "--nonce-db")?));
            }
            "--kernel-db" => {
                kernel_db = Some(PathBuf::from(next_val(args, &mut i, "--kernel-db")?));
            }
            "--source-dir" => {
                source_dir = Some(PathBuf::from(next_val(args, &mut i, "--source-dir")?));
            }
            "--generation" => {
                generation = Some(
                    next_val(args, &mut i, "--generation")?
                        .parse::<u64>()
                        .map_err(|e| format!("invalid --generation: {e}"))?,
                );
            }
            "--trust-root-version" => {
                trust_root_version = next_val(args, &mut i, "--trust-root-version")?
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --trust-root-version: {e}"))?;
            }
            "--reason" => reason = Some(next_val(args, &mut i, "--reason")?.to_owned()),
            "--confirm-generation-override" => confirm_override = true,
            other => return Err(format!("unknown bootstrap argument: {other}")),
        }
        i += 1;
    }
    match sub {
        "status" => {
            let line = srx_flow::bootstrap::cmd_bootstrap_status(&repo, home.as_deref())?;
            println!("{line}");
            Ok(ExitCode::SUCCESS)
        }
        "verify" => {
            let opts = srx_flow::bootstrap::BootstrapVerifyOptions {
                min_quorum,
                nonce_db: nonce_db.as_deref(),
                kernel_db: kernel_db.as_deref(),
            };
            let (_resolved, state) = srx_flow::bootstrap::verify_n1_bundle_with_options(
                &repo,
                home.as_deref(),
                trust_root.as_deref(),
                &opts,
            )?;
            println!(
                "OK: verified N-1 bootstrap bundle gen={} trust_root_v={}",
                state.min_generation, state.trust_root_version
            );
            Ok(ExitCode::SUCCESS)
        }
        "freeze" => {
            let why = reason.as_deref().unwrap_or("operator freeze");
            let freeze_path =
                srx_flow::bootstrap::cmd_bootstrap_freeze(&repo, home.as_deref(), why)?;
            println!("OK: froze self-host bootstrap at {}", freeze_path.display());
            Ok(ExitCode::SUCCESS)
        }
        "promote-slot" => {
            let src = source_dir.ok_or_else(|| "promote-slot requires --source-dir".to_owned())?;
            let gen_num =
                generation.ok_or_else(|| "promote-slot requires --generation".to_owned())?;
            let state = srx_flow::bootstrap::cmd_bootstrap_promote_slot(
                &repo,
                home.as_deref(),
                &src,
                gen_num,
                trust_root_version,
            )?;
            println!(
                "OK: promoted N-1 bootstrap slot to gen={}",
                state.min_generation
            );
            Ok(ExitCode::SUCCESS)
        }
        "recover-n2" => {
            let why = reason.ok_or_else(|| "recover-n2 requires --reason".to_owned())?;
            let state = srx_flow::bootstrap::cmd_bootstrap_recover_n2(
                &repo,
                home.as_deref(),
                &why,
                confirm_override,
            )?;
            println!(
                "OK: recovered n-minus-2 into n-minus-1 (gen={})",
                state.min_generation
            );
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown bootstrap subcommand: {other}")),
    }
}

fn dispatch_doors(args: &[String]) -> Result<ExitCode, String> {
    let sub = args
        .first()
        .ok_or_else(|| "missing doors subcommand: render, check, or list".to_owned())?;
    let mut repo = default_repo()?;
    let mut dry_run = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => repo = resolve_repo_flag(next_val(args, &mut i, "--repo")?)?,
            "--dry-run" => dry_run = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    match sub.as_str() {
        "render" => {
            let touched = render_doors(&repo, dry_run)?;
            let verb = if dry_run { "would update" } else { "updated" };
            for rel in &touched {
                println!("{rel}");
            }
            println!(
                "OK: agents render {verb} {} file(s) across {RUNTIME_COUNT} runtimes",
                touched.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        "check" => {
            let violations = check_doors(&repo)?;
            if violations.is_empty() {
                let count = list_doors(&repo)?.len();
                let has_rules = repo.join(CANONICAL_RULE_PATH).is_file();
                let has_hooks = repo.join(CANONICAL_HOOKS_PATH).is_file();
                if has_rules && has_hooks {
                    println!(
                        "OK: {count} doors, rules, and hooks synced across {RUNTIME_COUNT} runtimes"
                    );
                } else {
                    println!("OK: {count} doors synced across {RUNTIME_COUNT} runtimes");
                }
                Ok(ExitCode::SUCCESS)
            } else {
                for v in &violations {
                    eprintln!("FAIL [AGENT_DRIFT]: {v}");
                }
                Err(format!(
                    "{} agent validation error(s) found",
                    violations.len()
                ))
            }
        }
        "list" => {
            for (stem, desc, bytes) in list_doors(&repo)? {
                println!("{stem} ({bytes} B): {desc}");
            }
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown doors subcommand: {other}")),
    }
}

fn dispatch_report(args: &[String]) -> Result<ExitCode, String> {
    let sub = args.first().ok_or_else(|| {
        "missing report subcommand: schema, prepare, validate, or file".to_owned()
    })?;
    let rest = &args[1..];
    match sub.as_str() {
        "schema" => {
            let kind = rest
                .first()
                .ok_or_else(|| "missing report kind: bug or feature".to_owned())?;
            if rest.len() > 1 {
                return Err(format!("unknown argument: {}", rest[1]));
            }
            let repo = default_repo().unwrap_or_else(|_| PathBuf::from("."));
            print!("{}", report_schema(&repo, kind)?);
            Ok(ExitCode::SUCCESS)
        }
        "prepare" => {
            let mut repo = default_repo()?;
            let mut kind: Option<String> = None;
            let mut surface: Option<String> = None;
            let mut crate_scope: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--surface" => surface = Some(next_val(rest, &mut i, "--surface")?.to_owned()),
                    "--crate" => crate_scope = Some(next_val(rest, &mut i, "--crate")?.to_owned()),
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => kind = Some(pos.to_owned()),
                }
                i += 1;
            }
            let k = kind.ok_or_else(|| "missing report kind: bug or feature".to_owned())?;
            print!(
                "{}",
                prepare_report(&repo, &k, surface.as_deref(), crate_scope.as_deref())?
            );
            Ok(ExitCode::SUCCESS)
        }
        "validate" => {
            let mut repo = default_repo()?;
            let mut file: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--file" => file = Some(PathBuf::from(next_val(rest, &mut i, "--file")?)),
                    "--dry-run" => {}
                    "--json" => as_json = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let raw = read_input_json(file.as_ref())?;
            let validated = validate_report(&repo, &raw)?;
            if as_json {
                print!("{}", validated_to_json(&validated));
            } else {
                println!(
                    "OK: valid {} report title=\"{}\" redactions={} body_sha256={}",
                    validated.kind, validated.title, validated.redactions, validated.body_sha256
                );
                for w in &validated.warnings {
                    eprintln!("WARN: {w}");
                }
                println!("\n{}", validated.rendered_body);
            }
            Ok(ExitCode::SUCCESS)
        }
        "file" => {
            let mut repo = default_repo()?;
            let mut file: Option<PathBuf> = None;
            let mut confirm_sha: Option<String> = None;
            let mut target_repo: Option<String> = None;
            let mut offline_out: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--file" => file = Some(PathBuf::from(next_val(rest, &mut i, "--file")?)),
                    "--confirm-body-sha256" => {
                        confirm_sha =
                            Some(next_val(rest, &mut i, "--confirm-body-sha256")?.to_owned());
                    }
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--offline-out" => {
                        offline_out = Some(PathBuf::from(next_val(rest, &mut i, "--offline-out")?));
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let sha = confirm_sha.ok_or_else(|| {
                "missing --confirm-body-sha256 <64-hex>. Run `srx-flow report validate --dry-run --json` first."
                    .to_owned()
            })?;
            let raw = read_input_json(file.as_ref())?;
            let out = file_report(
                &repo,
                &raw,
                &sha,
                target_repo.as_deref(),
                offline_out.as_deref(),
            )?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown report subcommand: {other}")),
    }
}

fn dispatch_issue(args: &[String]) -> Result<ExitCode, String> {
    let sub = args.first().ok_or_else(|| {
        "missing issue subcommand: fetch, validate-intake, claim, comment, ci-status, or close"
            .to_owned()
    })?;
    let rest = &args[1..];
    match sub.as_str() {
        "fetch" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut opts = FetchOptions {
                stale_hours: DEFAULT_STALE_CLAIM_HOURS,
                ..FetchOptions::default()
            };
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--issue" => {
                        let raw = next_val(rest, &mut i, "--issue")?;
                        let n = raw
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --issue number: {raw}"))?;
                        opts.issue_nums.push(n);
                    }
                    "--label" => opts
                        .labels
                        .push(next_val(rest, &mut i, "--label")?.to_owned()),
                    "--type" => {
                        opts.issue_type = Some(next_val(rest, &mut i, "--type")?.to_owned());
                    }
                    "--include-claimed" => opts.include_claimed = true,
                    "--include-clarify" => opts.include_clarify = true,
                    "--stale-hours" => {
                        let raw = next_val(rest, &mut i, "--stale-hours")?;
                        opts.stale_hours = raw
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --stale-hours: {raw}"))?;
                    }
                    "--json" => opts.as_json = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            println!(
                "{}",
                fetch_issues_with_opts(&repo, target_repo.as_deref(), &opts)?
            );
            Ok(ExitCode::SUCCESS)
        }
        "validate-intake" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut issue_num: Option<u64> = None;
            let mut file: Option<PathBuf> = None;
            let mut profile: Option<String> = None;
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--issue" => {
                        let raw = next_val(rest, &mut i, "--issue")?;
                        issue_num = Some(
                            raw.parse::<u64>()
                                .map_err(|_| format!("invalid --issue number: {raw}"))?,
                        );
                    }
                    "--file" => file = Some(PathBuf::from(next_val(rest, &mut i, "--file")?)),
                    "--profile" => {
                        profile = Some(next_val(rest, &mut i, "--profile")?.to_owned());
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let raw = match (issue_num, file.as_ref()) {
                (Some(_), Some(_)) => {
                    eprintln!("ERROR: pass either --issue or --file, not both");
                    return Ok(ExitCode::from(2));
                }
                (Some(n), None) => match fetch_issue_for_intake(&repo, target_repo.as_deref(), n) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return Ok(ExitCode::from(2));
                    }
                },
                (None, f) => match read_input_json(f) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return Ok(ExitCode::from(2));
                    }
                },
            };
            let detected_profile = match profile.as_deref() {
                Some(p) => p.to_owned(),
                None => match repo_prefix_for(&repo).as_str() {
                    "prangri" => "prangri".to_owned(),
                    "shulni" => "shulni".to_owned(),
                    "mandrh" => "mandrh".to_owned(),
                    _ => "sharbh".to_owned(),
                },
            };
            let report = match validate_intake_json(&raw, &detected_profile) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    return Ok(ExitCode::from(2));
                }
            };
            if as_json {
                println!("{}", intake_report_to_json(&report));
            } else if report.security_redirect {
                println!(
                    "SECURITY_REDIRECT: issue #{} contains private vulnerability indicators.",
                    report.issue_number
                );
            } else if report.valid {
                println!(
                    "OK: valid {} intake #{} profile={} surface={} symptom={}",
                    report.issue_type,
                    report.issue_number,
                    report.profile,
                    report.surface,
                    report.symptom_kind
                );
            } else {
                println!(
                    "INVALID: issue #{} ({} error(s))",
                    report.issue_number,
                    report.errors.len()
                );
                for err in &report.errors {
                    println!("  [{}] {}: {}", err.code, err.field, err.message);
                }
            }
            if report.security_redirect {
                Ok(ExitCode::from(3))
            } else if report.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        "claim" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut assignee: Option<String> = None;
            let mut reclaim = false;
            let mut num: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--assignee" => {
                        assignee = Some(next_val(rest, &mut i, "--assignee")?.to_owned());
                    }
                    "--reclaim" => reclaim = true,
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => {
                        num = Some(
                            pos.parse::<u64>()
                                .map_err(|_| format!("invalid issue number: {pos}"))?,
                        );
                    }
                }
                i += 1;
            }
            let n = num.ok_or_else(|| "missing <issue-number>".to_owned())?;
            println!(
                "{}",
                claim_issue(
                    &repo,
                    target_repo.as_deref(),
                    n,
                    assignee.as_deref(),
                    reclaim
                )?
            );
            Ok(ExitCode::SUCCESS)
        }
        "comment" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut body: Option<String> = None;
            let mut mode = CommentMode::Plain;
            let mut num: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--body" => body = Some(next_val(rest, &mut i, "--body")?.to_owned()),
                    "--clarify" => mode = CommentMode::Clarify,
                    "--blocked" => mode = CommentMode::Blocked,
                    "--decision" => mode = CommentMode::Decision,
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => {
                        num = Some(
                            pos.parse::<u64>()
                                .map_err(|_| format!("invalid issue number: {pos}"))?,
                        );
                    }
                }
                i += 1;
            }
            let n = num.ok_or_else(|| "missing <issue-number>".to_owned())?;
            let b = body.ok_or_else(|| "missing --body <text>".to_owned())?;
            println!(
                "{}",
                comment_issue(&repo, target_repo.as_deref(), n, &b, mode)?
            );
            Ok(ExitCode::SUCCESS)
        }
        "ci-status" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut commit = "HEAD".to_owned();
            let mut as_json = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--commit" => commit = next_val(rest, &mut i, "--commit")?.to_owned(),
                    "--json" => as_json = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let status = ci_status(&repo, target_repo.as_deref(), &commit)?;
            if as_json {
                let mut obj = JsonValue::empty_object();
                obj.set("commit", JsonValue::String(status.commit.clone()));
                obj.set("on_origin_main", JsonValue::Bool(status.on_origin_main));
                obj.set("state", JsonValue::String(status.state.as_str().to_owned()));
                obj.set("runs_checked", JsonValue::Int(status.runs_checked as i64));
                println!("{}", obj.to_pretty_string());
            } else {
                println!(
                    "commit={} on_origin_main={} state={} runs={}",
                    &status.commit[..status.commit.len().min(12)],
                    status.on_origin_main,
                    status.state.as_str(),
                    status.runs_checked
                );
            }
            match status.state {
                CiState::Green => Ok(ExitCode::SUCCESS),
                CiState::Pending
                | CiState::Failed
                | CiState::ActionRequired
                | CiState::NotFound => Ok(ExitCode::from(1)),
                CiState::AvailabilityHold => Ok(ExitCode::from(2)),
            }
        }
        "close" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut class: Option<String> = None;
            let mut summary: Option<String> = None;
            let mut commit: Option<String> = None;
            let mut num: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--class" => class = Some(next_val(rest, &mut i, "--class")?.to_owned()),
                    "--summary" => summary = Some(next_val(rest, &mut i, "--summary")?.to_owned()),
                    "--commit" => commit = Some(next_val(rest, &mut i, "--commit")?.to_owned()),
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => {
                        num = Some(
                            pos.parse::<u64>()
                                .map_err(|_| format!("invalid issue number: {pos}"))?,
                        );
                    }
                }
                i += 1;
            }
            let n = num.ok_or_else(|| "missing <issue-number>".to_owned())?;
            let c = class.ok_or_else(|| "missing --class <class>".to_owned())?;
            let s = summary.ok_or_else(|| "missing --summary <text>".to_owned())?;
            println!(
                "{}",
                close_issue(&repo, target_repo.as_deref(), n, &c, &s, commit.as_deref())?
            );
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown issue subcommand: {other}")),
    }
}

fn dispatch_pr(args: &[String]) -> Result<ExitCode, String> {
    let sub = args
        .first()
        .ok_or_else(|| "missing pr subcommand: inspect or review".to_owned())?;
    let rest = &args[1..];
    match sub.as_str() {
        "inspect" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut include_diff = false;
            let mut max_diff_bytes = MAX_PR_DIFF_BYTES;
            let mut num: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--diff" => include_diff = true,
                    "--max-diff-bytes" => {
                        let raw = next_val(rest, &mut i, "--max-diff-bytes")?;
                        max_diff_bytes = raw
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --max-diff-bytes: {raw}"))?;
                    }
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => {
                        num = Some(
                            pos.parse::<u64>()
                                .map_err(|_| format!("invalid PR number: {pos}"))?,
                        );
                    }
                }
                i += 1;
            }
            let n = num.ok_or_else(|| "missing <pr-number>".to_owned())?;
            println!(
                "{}",
                inspect_pr(
                    &repo,
                    target_repo.as_deref(),
                    n,
                    include_diff,
                    max_diff_bytes
                )?
            );
            Ok(ExitCode::SUCCESS)
        }
        "review" => {
            let mut repo = default_repo()?;
            let mut target_repo: Option<String> = None;
            let mut event: Option<String> = None;
            let mut head_sha: Option<String> = None;
            let mut body: Option<String> = None;
            let mut body_file: Option<PathBuf> = None;
            let mut num: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--target-repo" => {
                        target_repo = Some(next_val(rest, &mut i, "--target-repo")?.to_owned());
                    }
                    "--event" => event = Some(next_val(rest, &mut i, "--event")?.to_owned()),
                    "--head-sha" => {
                        head_sha = Some(next_val(rest, &mut i, "--head-sha")?.to_owned());
                    }
                    "--body" => body = Some(next_val(rest, &mut i, "--body")?.to_owned()),
                    "--body-file" => {
                        body_file = Some(PathBuf::from(next_val(rest, &mut i, "--body-file")?));
                    }
                    other if other.starts_with("--") => {
                        return Err(format!("unknown argument: {other}"));
                    }
                    pos => {
                        num = Some(
                            pos.parse::<u64>()
                                .map_err(|_| format!("invalid PR number: {pos}"))?,
                        );
                    }
                }
                i += 1;
            }
            let n = num.ok_or_else(|| "missing <pr-number>".to_owned())?;
            let ev = event
                .ok_or_else(|| "missing --event <approve|request-changes|comment>".to_owned())?;
            let sha = head_sha.ok_or_else(|| "missing --head-sha <40-hex>".to_owned())?;
            let review_body = match (body, body_file.as_ref()) {
                (Some(_), Some(_)) => {
                    return Err("pass either --body or --body-file, not both".to_owned());
                }
                (Some(b), None) => b,
                (None, Some(path)) => read_input_json(Some(path))?,
                (None, None) => {
                    return Err("missing --body <text> or --body-file <path>".to_owned());
                }
            };
            println!(
                "{}",
                review_pr(&repo, target_repo.as_deref(), n, &ev, &sha, &review_body)?
            );
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown pr subcommand: {other}")),
    }
}

fn dispatch_recast(args: &[String]) -> Result<ExitCode, String> {
    let sub = args
        .first()
        .ok_or_else(|| "missing recast subcommand: verify".to_owned())?;
    let rest = &args[1..];
    match sub.as_str() {
        "verify" => {
            let mut repo = default_repo()?;
            let mut bundle_dir: Option<PathBuf> = None;
            let mut room_a_dir: Option<PathBuf> = None;
            let mut copy_to: Option<PathBuf> = None;
            let mut confirm_spec_sha256: Option<String> = None;
            let mut json_out = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--repo" => repo = resolve_repo_flag(next_val(rest, &mut i, "--repo")?)?,
                    "--bundle" => {
                        bundle_dir = Some(PathBuf::from(next_val(rest, &mut i, "--bundle")?));
                    }
                    "--room-a-dir" => {
                        room_a_dir = Some(PathBuf::from(next_val(rest, &mut i, "--room-a-dir")?));
                    }
                    "--copy-to" => {
                        copy_to = Some(PathBuf::from(next_val(rest, &mut i, "--copy-to")?));
                    }
                    "--confirm-spec-sha256" => {
                        confirm_spec_sha256 =
                            Some(next_val(rest, &mut i, "--confirm-spec-sha256")?.to_owned());
                    }
                    "--json" => json_out = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let bundle = bundle_dir.ok_or_else(|| "missing --bundle <path>".to_owned())?;
            let opts = RecastVerifyOptions {
                repo,
                bundle_dir: bundle,
                room_a_dir,
                copy_to,
                confirm_spec_sha256,
                probe_roots_override: None,
            };
            match verify_recast(&opts) {
                Ok(report) => {
                    if json_out {
                        print!("{}", format_verify_report_json(&report));
                    } else {
                        print!("{}", format_verify_report_human(&report));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(RecastVerifyError::PolicyDenied(report)) => {
                    if json_out {
                        print!("{}", format_verify_report_json(&report));
                    } else {
                        eprint!("{}", format_verify_report_human(&report));
                    }
                    Ok(ExitCode::from(2))
                }
                Err(RecastVerifyError::Runtime(msg)) => Err(msg),
            }
        }
        other => Err(format!("unknown recast subcommand: {other}")),
    }
}
