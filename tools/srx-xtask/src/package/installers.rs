use super::{installer_templates, manifests, taps};
use std::fs;
use std::path::PathBuf;

pub fn render_install_sh(allowed_signers: &str) -> String {
    installer_templates::render_install_sh(allowed_signers)
}

pub fn render_install_ps1(allowed_signers: &str) -> String {
    installer_templates::render_install_ps1(allowed_signers)
}

fn print_usage() {
    println!("Usage: cargo xtask release render-installers --out <dir> [--allowed-signers <path>]");
}

pub fn run_render_installers(repo_root: &std::path::Path, args: &[String]) -> Result<(), String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut allowed_signers = repo_root.join(".srx").join("allowed_signers");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "--out" => out_dir = Some(PathBuf::from(taps::next_val(args, &mut i, "--out")?)),
            "--allowed-signers" => {
                allowed_signers = PathBuf::from(taps::next_val(args, &mut i, "--allowed-signers")?);
            }
            other => return Err(format!("Unknown render-installers argument '{other}'.")),
        }
        i += 1;
    }
    let out_dir = out_dir.ok_or_else(|| "Missing required flag --out <dir>.".to_owned())?;
    let signers =
        crate::dispatch::read_regular_utf8_capped(&allowed_signers, 64 * 1024).map_err(|e| {
            format!(
                "Cannot read allowed signers {}: {e}",
                allowed_signers.display()
            )
        })?;
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Cannot create output dir {}: {e}", out_dir.display()))?;
    let sh_path = out_dir.join("install.sh");
    let ps1_path = out_dir.join("install.ps1");
    manifests::write_atomic_nofollow(&sh_path, render_install_sh(&signers).as_bytes())?;
    manifests::write_atomic_nofollow(&ps1_path, render_install_ps1(&signers).as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sh_path, fs::Permissions::from_mode(0o755));
    }
    println!("RENDERED: {} and {}", sh_path.display(), ps1_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn hardening_render_installers_rejects_symlink_and_oversized_signers()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-xtask-installers-hardening-{}-{nanos}",
            std::process::id()
        ));
        let out_dir = dir.join("out");
        fs::create_dir_all(&dir)?;

        let real_signers = dir.join("allowed_signers");
        fs::write(&real_signers, "test@example.com ssh-ed25519 AAAA\n")?;

        #[cfg(unix)]
        {
            let link_signers = dir.join("allowed_signers_link");
            std::os::unix::fs::symlink(&real_signers, &link_signers)?;
            let args = vec![
                "--out".to_owned(),
                out_dir.to_string_lossy().into_owned(),
                "--allowed-signers".to_owned(),
                link_signers.to_string_lossy().into_owned(),
            ];
            let err = run_render_installers(&dir, &args);
            assert!(
                err.is_err(),
                "expected symlink allowed_signers to be rejected"
            );
        }

        let oversized_signers = dir.join("allowed_signers_oversized");
        let file = fs::File::create(&oversized_signers)?;
        file.set_len(64 * 1024 + 1)?;
        let args = vec![
            "--out".to_owned(),
            out_dir.to_string_lossy().into_owned(),
            "--allowed-signers".to_owned(),
            oversized_signers.to_string_lossy().into_owned(),
        ];
        let err = run_render_installers(&dir, &args);
        assert!(
            err.is_err(),
            "expected oversized allowed_signers to be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
