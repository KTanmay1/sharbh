use super::{
    distros::{
        ALL_REPOS, DEFAULT_PACKAGES_REPO, render_tool_manifests, render_unified_flake,
        resolve_latest_release_tag,
    },
    installers,
    taps::{
        DEFAULT_BUCKET_REPO, DEFAULT_TAP_REPO, NEXT_STAGE_SEQ, ParsedTag, TempDirGuard,
        TrinityRepo, default_worktree_root, download_and_verify_release_sums, next_val,
        parse_trinity_tag, publish_repo_files, read_git_config_value, render_trinity_manifests,
        run_checked, validate_repo_slug,
    },
};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

#[derive(Debug)]
struct SyncOpts {
    repos: Vec<TrinityRepo>,
    tag: Option<String>,
    dry_run: bool,
    skip_sig_verify: bool,
    skip_taps: bool,
    skip_manifests: bool,
    dispatch_oci: bool,
    tap_repo: String,
    bucket_repo: String,
    packages_repo: String,
    allowed_signers: PathBuf,
    worktree_root: PathBuf,
    user_name: Option<String>,
    user_email: Option<String>,
}

#[derive(Debug, Default)]
struct AssembledRegistries {
    homebrew: BTreeMap<String, String>,
    scoop: BTreeMap<String, String>,
    packages: BTreeMap<String, String>,
    tags_summary: Vec<String>,
    oci_targets: Vec<(TrinityRepo, String)>,
}

fn print_usage() {
    println!(
        "Usage: cargo xtask release publish-all --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all> [--tag <v...>] [options]"
    );
    println!("Options:");
    println!(
        "  --dry-run                    Download, verify SSHSIG, and print all planned digests"
    );
    println!("  --skip-sig-verify            Skip ssh-keygen SSHSIG verification");
    println!("  --skip-taps                  Skip Homebrew tap and Scoop bucket updates");
    println!("  --skip-manifests             Skip unified Tantrh/packages updates");
    println!("  --dispatch-oci               Trigger oci.yml for each selected repository");
    println!(
        "  --tap-repo <owner/name>      Homebrew tap repository (default: {DEFAULT_TAP_REPO})"
    );
    println!(
        "  --bucket-repo <owner/name>   Scoop bucket repository (default: {DEFAULT_BUCKET_REPO})"
    );
    println!(
        "  --packages-repo <owner/name> Packages repository (default: {DEFAULT_PACKAGES_REPO})"
    );
    println!("  --allowed-signers <path>     Allowed signers file (default: .srx/allowed_signers)");
    println!("  --worktree-root <dir>        Temporary clone parent directory");
    println!("  --user-name <name>           Repo-local git user.name for registry commits");
    println!("  --user-email <email>         Repo-local git user.email for registry commits");
}

fn parse_opts(repo_root: &Path, args: &[String]) -> Result<Option<SyncOpts>, String> {
    let mut repo_arg: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut dry_run = false;
    let mut skip_sig_verify = false;
    let mut skip_taps = false;
    let mut skip_manifests = false;
    let mut dispatch_oci = false;
    let mut tap_repo = DEFAULT_TAP_REPO.to_owned();
    let mut bucket_repo = DEFAULT_BUCKET_REPO.to_owned();
    let mut packages_repo = DEFAULT_PACKAGES_REPO.to_owned();
    let mut allowed_signers = repo_root.join(".srx").join("allowed_signers");
    let mut worktree_root = default_worktree_root();
    let mut user_name = read_git_config_value(repo_root, "user.name");
    let mut user_email = read_git_config_value(repo_root, "user.email");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--repo" => repo_arg = Some(next_val(args, &mut i, "--repo")?.to_owned()),
            "--tag" => tag = Some(next_val(args, &mut i, "--tag")?.to_owned()),
            "--dry-run" => dry_run = true,
            "--skip-sig-verify" => skip_sig_verify = true,
            "--skip-taps" => skip_taps = true,
            "--skip-manifests" => skip_manifests = true,
            "--dispatch-oci" => dispatch_oci = true,
            "--tap-repo" => tap_repo = validate_repo_slug(next_val(args, &mut i, "--tap-repo")?)?,
            "--bucket-repo" => {
                bucket_repo = validate_repo_slug(next_val(args, &mut i, "--bucket-repo")?)?;
            }
            "--packages-repo" => {
                packages_repo = validate_repo_slug(next_val(args, &mut i, "--packages-repo")?)?;
            }
            "--allowed-signers" => {
                allowed_signers = PathBuf::from(next_val(args, &mut i, "--allowed-signers")?);
            }
            "--worktree-root" => {
                worktree_root = PathBuf::from(next_val(args, &mut i, "--worktree-root")?);
            }
            "--user-name" => user_name = Some(next_val(args, &mut i, "--user-name")?.to_owned()),
            "--user-email" => user_email = Some(next_val(args, &mut i, "--user-email")?.to_owned()),
            other => return Err(format!("Unknown publish-all argument '{other}'.")),
        }
        i += 1;
    }

    if skip_taps && skip_manifests && !dispatch_oci {
        return Err(
            "Nothing to do: --skip-taps and --skip-manifests cannot both be set unless --dispatch-oci is enabled."
                .to_owned(),
        );
    }

    let raw_repo = repo_arg.ok_or_else(|| {
        "Missing required flag --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all>."
            .to_owned()
    })?;
    let repos = if raw_repo.trim() == "all" {
        if tag.is_some() {
            return Err("--tag cannot be combined with --repo all.".to_owned());
        }
        ALL_REPOS.to_vec()
    } else {
        vec![TrinityRepo::parse(&raw_repo)?]
    };

    Ok(Some(SyncOpts {
        repos,
        tag,
        dry_run,
        skip_sig_verify,
        skip_taps,
        skip_manifests,
        dispatch_oci,
        tap_repo,
        bucket_repo,
        packages_repo,
        allowed_signers,
        worktree_root,
        user_name,
        user_email,
    }))
}

type VerifiedRelease = (TrinityRepo, ParsedTag, Option<BTreeMap<String, String>>);

fn assemble_registries(
    inputs: &[VerifiedRelease],
    signers_text: Option<&str>,
    skip_taps: bool,
    skip_manifests: bool,
    dispatch_oci: bool,
) -> Result<AssembledRegistries, String> {
    let mut out = AssembledRegistries::default();

    for (repo, parsed, maybe_sums) in inputs {
        out.tags_summary
            .push(format!("{}@{}", repo.slug(), parsed.tag));
        if dispatch_oci {
            out.oci_targets.push((*repo, parsed.tag.clone()));
        }
        if skip_taps && skip_manifests {
            continue;
        }
        let sums = maybe_sums.as_ref().ok_or_else(|| {
            format!(
                "Missing verified SHA256SUMS for {}@{}.",
                repo.slug(),
                parsed.tag
            )
        })?;
        if !skip_taps {
            let rendered = render_trinity_manifests(*repo, parsed, sums)?;
            out.homebrew.extend(rendered.homebrew);
            out.scoop.extend(rendered.scoop);
        }
        if !skip_manifests {
            let tool_files = render_tool_manifests(*repo, parsed, sums)?;
            out.packages.extend(tool_files);
        }
    }

    if !skip_manifests {
        let signers = signers_text
            .ok_or_else(|| "Missing allowed_signers text for packages manifest sync.".to_owned())?;
        out.packages
            .insert("flake.nix".to_owned(), render_unified_flake());
        out.packages.insert(
            "install.sh".to_owned(),
            installers::render_install_sh(signers),
        );
        out.packages.insert(
            "install.ps1".to_owned(),
            installers::render_install_ps1(signers),
        );
        out.packages
            .insert(".srx/allowed_signers".to_owned(), signers.to_owned());
    }

    Ok(out)
}

fn print_registry_digests(target_repo: &str, files: &BTreeMap<String, String>) {
    for (path, content) in files {
        println!(
            "  {target_repo} {path} ({} B, sha256:{})",
            content.len(),
            &sha256_hex(content.as_bytes())[..16]
        );
    }
}

fn commit_subject(kind: &str, scope: &str, repos_len: usize, single_tag: &str) -> String {
    if repos_len == 1 {
        format!("chore({scope}): sync {single_tag}")
    } else {
        format!("chore({scope}): sync all 7 Tantrh {kind}")
    }
}

fn dispatch_oci_workflow(repo: TrinityRepo, tag: &str) -> Result<(), String> {
    let mut cmd = Command::new("gh");
    cmd.args([
        "workflow",
        "run",
        "oci.yml",
        "-R",
        repo.github_repo(),
        "-f",
        &format!("tag={tag}"),
    ]);
    run_checked(
        &mut cmd,
        &format!("gh workflow run oci.yml for {}@{tag}", repo.github_repo()),
    )?;
    println!("DISPATCHED: {} oci.yml tag={tag}", repo.github_repo());
    Ok(())
}

pub fn run_publish_all(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(opts) = parse_opts(repo_root, args)? else {
        return Ok(());
    };

    fs::create_dir_all(&opts.worktree_root).map_err(|e| {
        format!(
            "Cannot create worktree root {}: {e}",
            opts.worktree_root.display()
        )
    })?;
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage = opts
        .worktree_root
        .join(format!("srx-publish-all-{}-{seq}", std::process::id()));
    fs::create_dir_all(&stage)
        .map_err(|e| format!("Cannot create staging dir {}: {e}", stage.display()))?;
    let _guard = TempDirGuard {
        path: stage.clone(),
    };

    let signers_text = if opts.skip_manifests {
        None
    } else {
        Some(
            crate::dispatch::read_regular_utf8_capped(&opts.allowed_signers, 64 * 1024).map_err(
                |e| {
                    format!(
                        "Cannot read allowed signers {}: {e}",
                        opts.allowed_signers.display()
                    )
                },
            )?,
        )
    };

    let need_sums = !opts.skip_taps || !opts.skip_manifests;
    let mut inputs = Vec::with_capacity(opts.repos.len());
    for repo in &opts.repos {
        let tag = match &opts.tag {
            Some(t) => t.clone(),
            None => resolve_latest_release_tag(*repo)?,
        };
        let parsed = parse_trinity_tag(&tag)?;
        let sums = if need_sums {
            Some(download_and_verify_release_sums(
                *repo,
                &parsed,
                &stage.join(repo.slug()),
                &opts.allowed_signers,
                opts.skip_sig_verify,
            )?)
        } else {
            None
        };
        inputs.push((*repo, parsed, sums));
    }

    let assembled = assemble_registries(
        &inputs,
        signers_text.as_deref(),
        opts.skip_taps,
        opts.skip_manifests,
        opts.dispatch_oci,
    )?;

    if opts.dry_run {
        println!("DRY-RUN: {}", assembled.tags_summary.join(", "));
        if !opts.skip_taps {
            print_registry_digests(&opts.tap_repo, &assembled.homebrew);
            print_registry_digests(&opts.bucket_repo, &assembled.scoop);
        }
        if !opts.skip_manifests {
            print_registry_digests(&opts.packages_repo, &assembled.packages);
        }
        for (repo, tag) in &assembled.oci_targets {
            println!("  OCI {} oci.yml tag={tag}", repo.github_repo());
        }
        return Ok(());
    }

    let single = assembled
        .tags_summary
        .first()
        .map(String::as_str)
        .unwrap_or_default();
    if !opts.skip_taps {
        let tap_msg = commit_subject("releases", "tap", opts.repos.len(), single);
        publish_repo_files(
            &opts.tap_repo,
            &stage.join("homebrew-tap"),
            &assembled.homebrew,
            &tap_msg,
            opts.user_name.as_deref(),
            opts.user_email.as_deref(),
        )?;
        let bucket_msg = commit_subject("releases", "bucket", opts.repos.len(), single);
        publish_repo_files(
            &opts.bucket_repo,
            &stage.join("scoop-bucket"),
            &assembled.scoop,
            &bucket_msg,
            opts.user_name.as_deref(),
            opts.user_email.as_deref(),
        )?;
    }

    if !opts.skip_manifests {
        let pkg_msg = commit_subject(
            "releases and installers",
            "packages",
            opts.repos.len(),
            single,
        );
        publish_repo_files(
            &opts.packages_repo,
            &stage.join("packages"),
            &assembled.packages,
            &pkg_msg,
            opts.user_name.as_deref(),
            opts.user_email.as_deref(),
        )?;
    }

    for (repo, tag) in &assembled.oci_targets {
        dispatch_oci_workflow(*repo, tag)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_sums(stem: &str, version: &str) -> BTreeMap<String, String> {
        let h: String = std::iter::repeat_n('a', 64).collect();
        let mut sums = BTreeMap::new();
        for suffix in [
            "aarch64-apple-darwin.tar.gz",
            "x86_64-apple-darwin.tar.gz",
            "aarch64-unknown-linux-gnu.tar.gz",
            "x86_64-unknown-linux-gnu.tar.gz",
            "x86_64-pc-windows-msvc.zip",
            "aarch64-pc-windows-msvc.zip",
        ] {
            sums.insert(format!("{stem}-v{version}-{suffix}"), h.clone());
        }
        if stem == "sharbh-cli" {
            for extra in [
                format!("sharbh-v{version}-x86_64-pc-windows-msvc.msi"),
                format!("sharbh-v{version}-aarch64-pc-windows-msvc.msi"),
                format!("sharbh-v{version}-macos-universal.dmg"),
                format!("sharbh-fonts-v{version}.tar.gz"),
                format!("sharbh-icons-v{version}.tar.gz"),
            ] {
                sums.insert(extra, h.clone());
            }
        }
        sums
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_opts_handles_valid_and_invalid_combinations() {
        let root = Path::new("/tmp/sharbh-test");

        let help = parse_opts(root, &args(&["--help"])).unwrap_or_else(|e| panic!("help: {e}"));
        assert!(help.is_none());

        let all = parse_opts(
            root,
            &args(&["--repo", "all", "--dry-run", "--dispatch-oci"]),
        )
        .unwrap_or_else(|e| panic!("all: {e}"))
        .unwrap_or_else(|| panic!("expected Some opts"));
        assert_eq!(all.repos.len(), 7);
        assert!(all.dry_run);
        assert!(all.dispatch_oci);
        assert!(!all.skip_taps);
        assert!(!all.skip_manifests);

        let single = parse_opts(
            root,
            &args(&["--repo", "gateway", "--tag", "v0.0.1", "--skip-manifests"]),
        )
        .unwrap_or_else(|e| panic!("single: {e}"))
        .unwrap_or_else(|| panic!("expected Some opts"));
        assert_eq!(single.repos, vec![TrinityRepo::Gateway]);
        assert_eq!(single.tag.as_deref(), Some("v0.0.1"));
        assert!(single.skip_manifests);

        let oci_only = parse_opts(
            root,
            &args(&[
                "--repo",
                "all",
                "--skip-taps",
                "--skip-manifests",
                "--dispatch-oci",
            ]),
        )
        .unwrap_or_else(|e| panic!("oci only: {e}"))
        .unwrap_or_else(|| panic!("expected Some opts"));
        assert!(oci_only.skip_taps && oci_only.skip_manifests && oci_only.dispatch_oci);

        assert!(parse_opts(root, &args(&["--repo", "all", "--tag", "v0.0.1"])).is_err());
        assert!(
            parse_opts(
                root,
                &args(&["--repo", "all", "--skip-taps", "--skip-manifests"])
            )
            .is_err()
        );
        assert!(parse_opts(root, &args(&["--dry-run"])).is_err());
        assert!(parse_opts(root, &args(&["--repo", "sharbh", "--unknown"])).is_err());
        assert!(parse_opts(root, &args(&["--repo", "sharbh", "--tap-repo", "badslug"])).is_err());
        assert!(
            parse_opts(
                root,
                &args(&["--repo", "sharbh", "--bucket-repo", "../evil"])
            )
            .is_err()
        );
        assert!(
            parse_opts(
                root,
                &args(&["--repo", "sharbh", "--packages-repo", "a/b/c"])
            )
            .is_err()
        );
    }

    #[test]
    fn assemble_registries_builds_all_seven_repos_without_network() {
        let stems = [
            (TrinityRepo::Sharbh, "sharbh-cli", "v0.0.1-r6"),
            (TrinityRepo::Shulni, "shulni", "v0.0.1"),
            (TrinityRepo::Prangri, "prangri", "v0.0.1-r3"),
            (TrinityRepo::Mandrh, "mandrh", "v0.0.1-r1"),
            (TrinityRepo::Gateway, "gateway", "v0.0.1"),
            (TrinityRepo::Hub, "hub", "v0.0.1-r2"),
            (TrinityRepo::Cagebench, "cagebench", "v0.0.1-r3"),
        ];
        let inputs: Vec<_> = stems
            .into_iter()
            .map(|(repo, stem, tag)| {
                let parsed = parse_trinity_tag(tag).unwrap_or_else(|e| panic!("tag {tag}: {e}"));
                let sums = fake_sums(stem, &parsed.version);
                (repo, parsed, Some(sums))
            })
            .collect();

        let signers = "sarvex@sharbh ssh-ed25519 AAAA\n";
        let assembled = assemble_registries(&inputs, Some(signers), false, false, true)
            .unwrap_or_else(|e| panic!("assemble: {e}"));

        assert_eq!(assembled.tags_summary.len(), 7);
        assert_eq!(assembled.oci_targets.len(), 7);
        // 7 base formulae + 2 casks + sharbh-icons + 5 alpha formulae + sharbh-alpha cask = 16
        assert_eq!(assembled.homebrew.len(), 16);
        // 7 base buckets + 5 alpha buckets = 12
        assert_eq!(assembled.scoop.len(), 12);
        // 7 * 6 manifest files + flake.nix + install.sh + install.ps1 + .srx/allowed_signers = 46
        assert_eq!(assembled.packages.len(), 46);
        assert!(assembled.packages.contains_key("flake.nix"));
        assert!(assembled.packages.contains_key("install.sh"));
        assert!(assembled.packages.contains_key("install.ps1"));
        assert!(assembled.packages.contains_key(".srx/allowed_signers"));
    }
}
