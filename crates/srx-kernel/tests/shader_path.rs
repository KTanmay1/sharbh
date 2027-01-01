#[cfg(unix)]
mod unix_shader_path_tests {
    use srx_kernel::{KernelError, MAX_USER_SHADER_BYTES, load_confined_user_shader};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempGuard(PathBuf);

    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn non_temp_parent() -> PathBuf {
        if let Some(target) = std::env::var_os("CARGO_TARGET_DIR") {
            let p = PathBuf::from(target);
            if p.is_absolute() && !p.starts_with("/tmp") && !p.starts_with("/var/tmp") {
                return p;
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let p = PathBuf::from(home).join(".local/state/srx/tmp-shader-tests");
            let _ = std::fs::create_dir_all(&p);
            return p;
        }
        panic!("no non-temp parent directory available for shader_path test");
    }

    fn setup_private_fixture(name: &str) -> (TempGuard, PathBuf, PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root =
            non_temp_parent().join(format!("srx-shader-{name}-{}-{nanos}", std::process::id()));
        let xdg = root.join("xdg");
        let srx_dir = xdg.join("srx");
        let shaders_dir = srx_dir.join("shaders");
        let repo_root = root.join("repo");
        std::fs::create_dir_all(&shaders_dir).unwrap_or_else(|e| panic!("mkdir shaders: {e}"));
        std::fs::create_dir_all(&repo_root).unwrap_or_else(|e| panic!("mkdir repo: {e}"));
        for d in [&root, &xdg, &srx_dir, &shaders_dir, &repo_root] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("chmod 0700 {}: {e}", d.display()));
        }
        (TempGuard(root), xdg, shaders_dir, repo_root)
    }

    fn write_shader(path: &Path, bytes: &[u8], mode: u32) -> String {
        std::fs::write(path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("chmod {mode:o}: {e}"));
        blake3::hash(bytes).to_hex().to_string()
    }

    #[test]
    fn valid_0600_shader_inside_0700_dirs_passes() {
        let (_g, xdg, shaders_dir, repo_root) = setup_private_fixture("ok");
        let file = shaders_dir.join("tint.wgsl");
        let payload = b"@fragment fn main() -> @location(0) vec4<f32> { return vec4(0.5); }\n";
        let digest = write_shader(&file, payload, 0o600);

        let loaded = load_confined_user_shader(&xdg, &file, &digest, &[repo_root.as_path()])
            .unwrap_or_else(|e| panic!("expected ok: {e}"));
        assert_eq!(loaded, payload);
    }

    #[test]
    fn symlink_escape_and_symlink_dir_fail() {
        let (_g, xdg, shaders_dir, repo_root) = setup_private_fixture("sym");
        let outside = repo_root.join("outside.wgsl");
        let payload = b"outside";
        let digest = write_shader(&outside, payload, 0o600);

        let link = shaders_dir.join("link.wgsl");
        std::os::unix::fs::symlink(&outside, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            load_confined_user_shader(&xdg, &link, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        let real_sub = repo_root.join("sub");
        std::fs::create_dir_all(&real_sub).unwrap_or_else(|e| panic!("mkdir sub: {e}"));
        let sub_target = real_sub.join("inner.wgsl");
        let sub_digest = write_shader(&sub_target, payload, 0o600);
        let link_dir = shaders_dir.join("sublink");
        std::os::unix::fs::symlink(&real_sub, &link_dir)
            .unwrap_or_else(|e| panic!("symlink dir: {e}"));
        assert!(matches!(
            load_confined_user_shader(&xdg, &link_dir.join("inner.wgsl"), &sub_digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));
    }

    #[test]
    fn parent_traversal_and_repo_root_containment_fail() {
        let (_g, xdg, shaders_dir, repo_root) = setup_private_fixture("trav");
        let file = shaders_dir.join("ok.wgsl");
        let digest = write_shader(&file, b"ok", 0o600);

        let traversed = shaders_dir.join("sub").join("..").join("ok.wgsl");
        assert!(matches!(
            load_confined_user_shader(&xdg, &traversed, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        // Candidate inside repo_root fails even when repo_root == shaders_dir.
        let repo_file = repo_root.join("in_repo.wgsl");
        let repo_digest = write_shader(&repo_file, b"repo", 0o600);
        assert!(matches!(
            load_confined_user_shader(&xdg, &repo_file, &repo_digest, &[repo_root.as_path()]),
            Err(KernelError::PolicyDenied(_))
        ));

        // Passing xdg as a repo_root rejects shaders residing inside the repo tree.
        assert!(matches!(
            load_confined_user_shader(&xdg, &file, &digest, &[xdg.as_path()]),
            Err(KernelError::PolicyDenied(_))
        ));
    }

    #[test]
    fn permissive_0644_and_0777_file_or_dir_modes_fail() {
        let (_g, xdg, shaders_dir, _repo_root) = setup_private_fixture("mode");
        let file = shaders_dir.join("perm.wgsl");
        let digest = write_shader(&file, b"perm", 0o644);
        assert!(matches!(
            load_confined_user_shader(&xdg, &file, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod 0777 file: {e}"));
        assert!(matches!(
            load_confined_user_shader(&xdg, &file, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 0600 file: {e}"));
        std::fs::set_permissions(&shaders_dir, std::fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod 0777 dir: {e}"));
        assert!(matches!(
            load_confined_user_shader(&xdg, &file, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        std::fs::set_permissions(&shaders_dir, std::fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 0644 dir: {e}"));
        assert!(matches!(
            load_confined_user_shader(&xdg, &file, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));
    }

    #[test]
    fn tmp_xdg_oversized_file_and_wrong_blake3_fail() {
        // /tmp xdg_config_home is rejected.
        let fake_tmp = PathBuf::from("/tmp/srx-shader-tmp-check");
        let fake_file = fake_tmp.join("srx/shaders/a.wgsl");
        let digest = "0".repeat(64);
        assert!(matches!(
            load_confined_user_shader(&fake_tmp, &fake_file, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        let (_g, xdg, shaders_dir, _repo_root) = setup_private_fixture("size");
        let big = shaders_dir.join("big.wgsl");
        let big_bytes = vec![b'a'; MAX_USER_SHADER_BYTES + 1];
        let big_digest = write_shader(&big, &big_bytes, 0o600);
        assert!(matches!(
            load_confined_user_shader(&xdg, &big, &big_digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        let small = shaders_dir.join("small.wgsl");
        let _small_digest = write_shader(&small, b"hello", 0o600);
        let wrong_digest = "f".repeat(64);
        assert!(matches!(
            load_confined_user_shader(&xdg, &small, &wrong_digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));
        let upper_digest = blake3::hash(b"hello").to_hex().to_ascii_uppercase();
        assert!(matches!(
            load_confined_user_shader(&xdg, &small, &upper_digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));
    }

    #[test]
    fn hardlink_dev_shm_and_var_folders_fail() {
        let (_g, xdg, shaders_dir, repo_root) = setup_private_fixture("hardlink");
        let file = shaders_dir.join("hl.wgsl");
        let digest = write_shader(&file, b"hardlink", 0o600);
        let extra = repo_root.join("hl_alias.wgsl");
        std::fs::hard_link(&file, &extra).unwrap_or_else(|e| panic!("hard_link: {e}"));
        assert!(matches!(
            load_confined_user_shader(&xdg, &file, &digest, &[]),
            Err(KernelError::PolicyDenied(_))
        ));

        for forbidden_root in ["/dev/shm/srx-hl", "/var/folders/aa/bb/srx-hl"] {
            let p = PathBuf::from(forbidden_root);
            let f = p.join("srx/shaders/a.wgsl");
            assert!(matches!(
                load_confined_user_shader(&p, &f, &"0".repeat(64), &[]),
                Err(KernelError::PolicyDenied(_))
            ));
        }
    }
}
