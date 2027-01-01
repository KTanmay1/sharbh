use super::{
    V01_CLI_BINS, deb, installers,
    taps::{
        self, ParsedTag, TempDirGuard, TrinityRepo, default_worktree_root, next_val,
        parse_trinity_tag, read_git_config_value, require_hash, run_checked, validate_repo_slug,
    },
};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;

pub(crate) const DEFAULT_PACKAGES_REPO: &str = "Tantrh/packages";
const PENDING: &str = "<SHA256_PENDING>";

pub const ALL_REPOS: &[TrinityRepo] = &[
    TrinityRepo::Sharbh,
    TrinityRepo::Shulni,
    TrinityRepo::Prangri,
    TrinityRepo::Mandrh,
    TrinityRepo::Gateway,
    TrinityRepo::Hub,
    TrinityRepo::Cagebench,
];

#[derive(Debug, Clone, Copy)]
struct ToolSpec {
    repo: TrinityRepo,
    pkg: &'static str,
    archive_stem: &'static str,
    winget_name: &'static str,
    display_name: &'static str,
    description: &'static str,
    homepage: &'static str,
    posix_bins: &'static [&'static str],
    win_nested_bins: &'static [(&'static str, &'static str)],
    install_kind: InstallKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallKind {
    Sharbh,
    Shulni,
    Prangri,
    SimpleBin,
    Cagebench,
}

fn spec_for(repo: TrinityRepo) -> ToolSpec {
    match repo {
        TrinityRepo::Sharbh => ToolSpec {
            repo,
            pkg: "sharbh",
            archive_stem: "sharbh-cli",
            winget_name: "Sharbh",
            display_name: "Sharbh",
            description: "Modular pure-Rust Agentic Development Environment (CLI and TUI)",
            homepage: "https://sharbh.dev",
            posix_bins: &["srx"],
            win_nested_bins: &[("srx.exe", "srx")],
            install_kind: InstallKind::Sharbh,
        },
        TrinityRepo::Shulni => ToolSpec {
            repo,
            pkg: "shulni",
            archive_stem: "shulni",
            winget_name: "Shulni",
            display_name: "Shulni",
            description: "Shulni systems programming language compiler, LSP, and C11 bridge",
            homepage: "https://shulni.dev",
            posix_bins: &["srx-sn", "sn-lsp", "sn-bridge", "sn-reg"],
            win_nested_bins: &[
                ("srx-sn.exe", "srx-sn"),
                ("sn-lsp.exe", "sn-lsp"),
                ("sn-bridge.exe", "sn-bridge"),
                ("sn-reg.exe", "sn-reg"),
            ],
            install_kind: InstallKind::Shulni,
        },
        TrinityRepo::Prangri => ToolSpec {
            repo,
            pkg: "prangri",
            archive_stem: "prangri",
            winget_name: "Prangri",
            display_name: "Prangri",
            description: "Prangri pure-Rust GUI toolkit, SBC renderer, and C11 ABI headers",
            homepage: "https://prangri.dev",
            posix_bins: &["srx-sbc", "srx-gui"],
            win_nested_bins: &[("srx-sbc.exe", "srx-sbc"), ("srx-gui.exe", "srx-gui")],
            install_kind: InstallKind::Prangri,
        },
        TrinityRepo::Mandrh => ToolSpec {
            repo,
            pkg: "mandrh",
            archive_stem: "mandrh",
            winget_name: "Mandrh",
            display_name: "Mandrh",
            description: "Mandrh capability-isolated Agentic Operating System lifecycle CLI",
            homepage: "https://mandrh.dev",
            posix_bins: &["mn"],
            win_nested_bins: &[("bin/mn.exe", "mn")],
            install_kind: InstallKind::SimpleBin,
        },
        TrinityRepo::Gateway => ToolSpec {
            repo,
            pkg: "srx-gateway",
            archive_stem: "gateway",
            winget_name: "SrxGateway",
            display_name: "Sharbh Gateway",
            description: "Pure-Rust blind-streaming inference router for Sharbh",
            homepage: "https://sharbh.dev",
            posix_bins: &["srx-gateway"],
            win_nested_bins: &[("bin/srx-gateway.exe", "srx-gateway")],
            install_kind: InstallKind::SimpleBin,
        },
        TrinityRepo::Hub => ToolSpec {
            repo,
            pkg: "srx-hub",
            archive_stem: "hub",
            winget_name: "SrxHub",
            display_name: "Sharbh Hub",
            description: "Static TUF and DSSE signed catalog tool for Sharbh Hub",
            homepage: "https://hub.sharbh.dev",
            posix_bins: &["srx-hub"],
            win_nested_bins: &[("bin/srx-hub.exe", "srx-hub")],
            install_kind: InstallKind::SimpleBin,
        },
        TrinityRepo::Cagebench => ToolSpec {
            repo,
            pkg: "cagebench",
            archive_stem: "cagebench",
            winget_name: "Cagebench",
            display_name: "CageBench",
            description: "Open-source ADE default confinement and MCP boundary benchmark",
            homepage: "https://tantrh.com",
            posix_bins: &["cagebench"],
            win_nested_bins: &[("bin/cagebench.exe", "cagebench")],
            install_kind: InstallKind::Cagebench,
        },
    }
}

fn dl_url(repo: TrinityRepo, tag: &str, filename: &str) -> String {
    format!(
        "https://github.com/{}/releases/download/{tag}/{filename}",
        repo.github_repo()
    )
}

pub fn render_unified_flake() -> String {
    let mut pkg_lines = String::new();
    for repo in ALL_REPOS {
        let s = spec_for(*repo);
        pkg_lines.push_str(&format!(
            "          {} = pkgs.callPackage ./nix/{}.nix {{}};\n",
            s.pkg, s.pkg
        ));
    }
    format!(
        r#"{{
  description = "Tantrh pure-Rust tools and ADE toolchain";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = {{ self, nixpkgs }}:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {{
      packages = forAllSystems (system:
        let pkgs = import nixpkgs {{ inherit system; }};
        in {{
{pkg_lines}          default = pkgs.callPackage ./nix/sharbh.nix {{}};
        }});
    }};
}}
"#
    )
}

fn render_nix_derivation(
    spec: ToolSpec,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mac_arm = format!(
        "{}-v{version}-aarch64-apple-darwin.tar.gz",
        spec.archive_stem
    );
    let mac_x64 = format!(
        "{}-v{version}-x86_64-apple-darwin.tar.gz",
        spec.archive_stem
    );
    let lin_x64 = format!(
        "{}-v{version}-x86_64-unknown-linux-gnu.tar.gz",
        spec.archive_stem
    );
    let lin_arm = format!(
        "{}-v{version}-aarch64-unknown-linux-gnu.tar.gz",
        spec.archive_stem
    );

    let install_body = match spec.install_kind {
        InstallKind::Sharbh => {
            "    mkdir -p $out/bin $out/libexec/sharbh $out/share/doc/sharbh\n    install -m755 bin/srx $out/bin/srx\n    install -m755 libexec/sharbh/* $out/libexec/sharbh/\n    install -m644 LICENSE NOTICE README.md $out/share/doc/sharbh/".to_owned()
        }
        InstallKind::Shulni => {
            "    mkdir -p $out/bin $out/share/shulni $out/share/doc/shulni\n    install -m755 bin/srx-sn bin/sn-lsp bin/sn-bridge bin/sn-reg $out/bin/\n    if [ -d share/shulni/stdlib ]; then cp -R share/shulni/stdlib $out/share/shulni/; fi\n    install -m644 LICENSE NOTICE README.md $out/share/doc/shulni/".to_owned()
        }
        InstallKind::Prangri => {
            "    mkdir -p $out/bin $out/include/prangri $out/share/doc/prangri\n    install -m755 bin/srx-sbc bin/srx-gui $out/bin/\n    if [ -d include/prangri ]; then cp -R include/prangri/. $out/include/prangri/; fi\n    install -m644 LICENSE NOTICE README.md $out/share/doc/prangri/".to_owned()
        }
        InstallKind::SimpleBin => {
            let b = spec.posix_bins[0];
            format!(
                "    mkdir -p $out/bin $out/share/doc/{pkg}\n    install -m755 bin/{b} $out/bin/{b}\n    install -m644 LICENSE NOTICE README.md $out/share/doc/{pkg}/",
                pkg = spec.pkg
            )
        }
        InstallKind::Cagebench => {
            "    mkdir -p $out/bin $out/share/cagebench $out/share/doc/cagebench\n    install -m755 bin/cagebench $out/bin/cagebench\n    cp -R adapters tasks disputes paper $out/share/cagebench/\n    install -m644 LICENSE LICENSE-CODE LICENSE-DATA NOTICE README.md $out/share/doc/cagebench/".to_owned()
        }
    };

    Ok(format!(
        r#"{{ lib, stdenvNoCC, fetchurl }}:
let
  sources = {{
    aarch64-darwin = {{
      url = "{mac_arm_url}";
      sha256 = "{mac_arm_sha}";
    }};
    x86_64-darwin = {{
      url = "{mac_x64_url}";
      sha256 = "{mac_x64_sha}";
    }};
    x86_64-linux = {{
      url = "{lin_x64_url}";
      sha256 = "{lin_x64_sha}";
    }};
    aarch64-linux = {{
      url = "{lin_arm_url}";
      sha256 = "{lin_arm_sha}";
    }};
  }};
  srcInfo = sources.${{stdenvNoCC.hostPlatform.system}} or (throw "Unsupported system: ${{stdenvNoCC.hostPlatform.system}}");
in
stdenvNoCC.mkDerivation {{
  pname = "{pkg}";
  version = "{version}";
  src = fetchurl srcInfo;
  sourceRoot = ".";
  dontFixup = true;
  installPhase = ''
{install_body}
  '';
  meta = with lib; {{
    description = "{desc}";
    homepage = "{homepage}";
    license = licenses.asl20;
    platforms = builtins.attrNames sources;
  }};
}}
"#,
        pkg = spec.pkg,
        desc = spec.description,
        homepage = spec.homepage,
        mac_arm_url = dl_url(spec.repo, tag, &mac_arm),
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_url = dl_url(spec.repo, tag, &mac_x64),
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_x64_url = dl_url(spec.repo, tag, &lin_x64),
        lin_x64_sha = require_hash(sums, &lin_x64)?,
        lin_arm_url = dl_url(spec.repo, tag, &lin_arm),
        lin_arm_sha = require_hash(sums, &lin_arm)?,
    ))
}

fn render_winget(
    spec: ToolSpec,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let x64_msi = format!("sharbh-v{version}-x86_64-pc-windows-msvc.msi");
    let arm64_msi = format!("sharbh-v{version}-aarch64-pc-windows-msvc.msi");
    let installers = if spec.repo == TrinityRepo::Sharbh
        && sums.contains_key(&x64_msi)
        && sums.contains_key(&arm64_msi)
    {
        format!(
            "  - Architecture: x64\n    InstallerType: wix\n    Scope: user\n    InstallerUrl: {x64_url}\n    InstallerSha256: {x64_sha}\n  - Architecture: arm64\n    InstallerType: wix\n    Scope: user\n    InstallerUrl: {arm64_url}\n    InstallerSha256: {arm64_sha}\n",
            x64_url = dl_url(spec.repo, tag, &x64_msi),
            x64_sha = require_hash(sums, &x64_msi)?.to_ascii_uppercase(),
            arm64_url = dl_url(spec.repo, tag, &arm64_msi),
            arm64_sha = require_hash(sums, &arm64_msi)?.to_ascii_uppercase(),
        )
    } else {
        let x64_zip = format!(
            "{}-v{version}-x86_64-pc-windows-msvc.zip",
            spec.archive_stem
        );
        let arm64_zip = format!(
            "{}-v{version}-aarch64-pc-windows-msvc.zip",
            spec.archive_stem
        );
        let mut nested = String::new();
        for (rel, alias) in spec.win_nested_bins {
            nested.push_str(&format!(
                "      - RelativeFilePath: {rel}\n        PortableCommandAlias: {alias}\n"
            ));
        }
        format!(
            "  - Architecture: x64\n    InstallerType: zip\n    NestedInstallerType: portable\n    NestedInstallerFiles:\n{nested}    InstallerUrl: {x64_url}\n    InstallerSha256: {x64_sha}\n  - Architecture: arm64\n    InstallerType: zip\n    NestedInstallerType: portable\n    NestedInstallerFiles:\n{nested}    InstallerUrl: {arm64_url}\n    InstallerSha256: {arm64_sha}\n",
            x64_url = dl_url(spec.repo, tag, &x64_zip),
            x64_sha = require_hash(sums, &x64_zip)?.to_ascii_uppercase(),
            arm64_url = dl_url(spec.repo, tag, &arm64_zip),
            arm64_sha = require_hash(sums, &arm64_zip)?.to_ascii_uppercase(),
        )
    };

    Ok(format!(
        "PackageIdentifier: Tantrh.{winget_name}\n\
         PackageVersion: {version}\n\
         PackageLocale: en-US\n\
         Publisher: Tantrh\n\
         PackageName: {display_name}\n\
         PackageUrl: {homepage}\n\
         License: Apache-2.0\n\
         ShortDescription: {desc}\n\
         Installers:\n\
         {installers}\
         ManifestType: singleton\n\
         ManifestVersion: 1.6.0\n",
        winget_name = spec.winget_name,
        display_name = spec.display_name,
        homepage = spec.homepage,
        desc = spec.description,
    ))
}

fn render_aur_pkgbuild(
    spec: ToolSpec,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let pkgver = deb::semver_to_arch_pkgver(version);
    let x64_tar = format!(
        "{}-v{version}-x86_64-unknown-linux-gnu.tar.gz",
        spec.archive_stem
    );
    let arm_tar = format!(
        "{}-v{version}-aarch64-unknown-linux-gnu.tar.gz",
        spec.archive_stem
    );
    let package_body = match spec.install_kind {
        InstallKind::Sharbh => {
            let helpers = V01_CLI_BINS
                .iter()
                .copied()
                .filter(|b| *b != "srx")
                .collect::<Vec<_>>()
                .join(" ");
            format!(
                "  install -Dm755 \"$srcdir/bin/srx\" \"$pkgdir/usr/bin/srx\"\n  for bin in {helpers}; do\n    install -Dm755 \"$srcdir/libexec/sharbh/$bin\" \"$pkgdir/usr/libexec/sharbh/$bin\"\n  done\n  install -Dm644 \"$srcdir/LICENSE\" \"$pkgdir/usr/share/licenses/$pkgname/LICENSE\"\n  install -Dm644 \"$srcdir/NOTICE\" \"$pkgdir/usr/share/licenses/$pkgname/NOTICE\""
            )
        }
        InstallKind::Shulni => {
            "  for bin in srx-sn sn-lsp sn-bridge sn-reg; do\n    install -Dm755 \"$srcdir/bin/$bin\" \"$pkgdir/usr/bin/$bin\"\n  done\n  if [ -d \"$srcdir/share/shulni/stdlib\" ]; then\n    mkdir -p \"$pkgdir/usr/share/shulni\"\n    cp -R \"$srcdir/share/shulni/stdlib\" \"$pkgdir/usr/share/shulni/stdlib\"\n  fi\n  install -Dm644 \"$srcdir/LICENSE\" \"$pkgdir/usr/share/licenses/$pkgname/LICENSE\"\n  install -Dm644 \"$srcdir/NOTICE\" \"$pkgdir/usr/share/licenses/$pkgname/NOTICE\"".to_owned()
        }
        InstallKind::Prangri => {
            "  for bin in srx-sbc srx-gui; do\n    install -Dm755 \"$srcdir/bin/$bin\" \"$pkgdir/usr/bin/$bin\"\n  done\n  if [ -d \"$srcdir/include/prangri\" ]; then\n    mkdir -p \"$pkgdir/usr/include/prangri\"\n    cp -R \"$srcdir/include/prangri/.\" \"$pkgdir/usr/include/prangri/\"\n  fi\n  install -Dm644 \"$srcdir/LICENSE\" \"$pkgdir/usr/share/licenses/$pkgname/LICENSE\"\n  install -Dm644 \"$srcdir/NOTICE\" \"$pkgdir/usr/share/licenses/$pkgname/NOTICE\"".to_owned()
        }
        InstallKind::SimpleBin => {
            let b = spec.posix_bins[0];
            format!(
                "  install -Dm755 \"$srcdir/bin/{b}\" \"$pkgdir/usr/bin/{b}\"\n  install -Dm644 \"$srcdir/LICENSE\" \"$pkgdir/usr/share/licenses/$pkgname/LICENSE\"\n  install -Dm644 \"$srcdir/NOTICE\" \"$pkgdir/usr/share/licenses/$pkgname/NOTICE\""
            )
        }
        InstallKind::Cagebench => {
            "  install -Dm755 \"$srcdir/bin/cagebench\" \"$pkgdir/usr/bin/cagebench\"\n  mkdir -p \"$pkgdir/usr/share/cagebench\"\n  cp -R \"$srcdir/adapters\" \"$srcdir/tasks\" \"$srcdir/disputes\" \"$srcdir/paper\" \"$pkgdir/usr/share/cagebench/\"\n  install -Dm644 \"$srcdir/LICENSE\" \"$pkgdir/usr/share/licenses/$pkgname/LICENSE\"\n  install -Dm644 \"$srcdir/LICENSE-DATA\" \"$pkgdir/usr/share/licenses/$pkgname/LICENSE-DATA\"\n  install -Dm644 \"$srcdir/NOTICE\" \"$pkgdir/usr/share/licenses/$pkgname/NOTICE\"".to_owned()
        }
    };

    Ok(format!(
        r#"# Maintainer: Sarvex Jatasra <sarvex.jatasra@gmail.com>
pkgname={pkg}-bin
pkgver={pkgver}
_ver={version}
pkgrel=1
pkgdesc="{desc}"
arch=('x86_64' 'aarch64')
url="{homepage}"
license=('Apache-2.0')
provides=('{pkg}')
conflicts=('{pkg}')
source_x86_64=("{x64_url}")
source_aarch64=("{arm_url}")
sha256sums_x86_64=('{x64_sha}')
sha256sums_aarch64=('{arm_sha}')

package() {{
{package_body}
}}
"#,
        pkg = spec.pkg,
        desc = spec.description,
        homepage = spec.homepage,
        x64_url = dl_url(spec.repo, tag, &x64_tar),
        arm_url = dl_url(spec.repo, tag, &arm_tar),
        x64_sha = require_hash(sums, &x64_tar)?,
        arm_sha = require_hash(sums, &arm_tar)?,
    ))
}

fn render_aur_srcinfo(
    spec: ToolSpec,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let pkgver = deb::semver_to_arch_pkgver(version);
    let x64_tar = format!(
        "{}-v{version}-x86_64-unknown-linux-gnu.tar.gz",
        spec.archive_stem
    );
    let arm_tar = format!(
        "{}-v{version}-aarch64-unknown-linux-gnu.tar.gz",
        spec.archive_stem
    );
    Ok(format!(
        "pkgbase = {pkg}-bin\n\
         \tpkgdesc = {desc}\n\
         \tpkgver = {pkgver}\n\
         \tpkgrel = 1\n\
         \turl = {homepage}\n\
         \tarch = x86_64\n\
         \tarch = aarch64\n\
         \tlicense = Apache-2.0\n\
         \tprovides = {pkg}\n\
         \tconflicts = {pkg}\n\
         \tsource_x86_64 = {x64_url}\n\
         \tsha256sums_x86_64 = {x64_sha}\n\
         \tsource_aarch64 = {arm_url}\n\
         \tsha256sums_aarch64 = {arm_sha}\n\n\
         pkgname = {pkg}-bin\n",
        pkg = spec.pkg,
        desc = spec.description,
        homepage = spec.homepage,
        x64_url = dl_url(spec.repo, tag, &x64_tar),
        x64_sha = require_hash(sums, &x64_tar)?,
        arm_url = dl_url(spec.repo, tag, &arm_tar),
        arm_sha = require_hash(sums, &arm_tar)?,
    ))
}

fn render_choco_nuspec(spec: ToolSpec, version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>{pkg}</id>
    <version>{version}</version>
    <title>{title}</title>
    <authors>Sarvex Jatasra</authors>
    <owners>Tantrh</owners>
    <licenseUrl>https://github.com/{gh}/blob/main/LICENSE</licenseUrl>
    <projectUrl>{homepage}</projectUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <description>{desc}</description>
    <tags>tantrh rust cli apache-2.0</tags>
  </metadata>
  <files>
    <file src="tools\**" target="tools" />
  </files>
</package>
"#,
        pkg = spec.pkg,
        title = spec.display_name,
        gh = spec.repo.github_repo(),
        homepage = spec.homepage,
        desc = spec.description,
    )
}

fn render_choco_install_ps1(
    spec: ToolSpec,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let x64_zip = format!(
        "{}-v{version}-x86_64-pc-windows-msvc.zip",
        spec.archive_stem
    );
    let arm64_zip = format!(
        "{}-v{version}-aarch64-pc-windows-msvc.zip",
        spec.archive_stem
    );
    Ok(format!(
        r#"$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {{
  $url = '{arm64_url}'
  $checksum = '{arm64_sha}'
}} else {{
  $url = '{x64_url}'
  $checksum = '{x64_sha}'
}}
Install-ChocolateyZipPackage -PackageName '{pkg}' -Url64bit $url -Checksum64 $checksum -ChecksumType64 'sha256' -UnzipLocation $toolsDir
"#,
        pkg = spec.pkg,
        arm64_url = dl_url(spec.repo, tag, &arm64_zip),
        arm64_sha = require_hash(sums, &arm64_zip)?.to_ascii_uppercase(),
        x64_url = dl_url(spec.repo, tag, &x64_zip),
        x64_sha = require_hash(sums, &x64_zip)?.to_ascii_uppercase(),
    ))
}

pub fn render_tool_manifests(
    repo: TrinityRepo,
    parsed: &ParsedTag,
    sums: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let spec = spec_for(repo);
    let v = parsed.version.as_str();
    let tag = parsed.tag.as_str();
    let mut files = BTreeMap::new();
    files.insert(
        format!("nix/{}.nix", spec.pkg),
        render_nix_derivation(spec, v, tag, sums)?,
    );
    files.insert(
        format!(
            "winget/manifests/t/Tantrh/{}/{v}/Tantrh.{}.yaml",
            spec.winget_name, spec.winget_name
        ),
        render_winget(spec, v, tag, sums)?,
    );
    files.insert(
        format!("aur/{}-bin/PKGBUILD", spec.pkg),
        render_aur_pkgbuild(spec, v, tag, sums)?,
    );
    files.insert(
        format!("aur/{}-bin/.SRCINFO", spec.pkg),
        render_aur_srcinfo(spec, v, tag, sums)?,
    );
    files.insert(
        format!("chocolatey/{}/{}.nuspec", spec.pkg, spec.pkg),
        render_choco_nuspec(spec, v),
    );
    files.insert(
        format!("chocolatey/{}/tools/chocolateyinstall.ps1", spec.pkg),
        render_choco_install_ps1(spec, v, tag, sums)?,
    );

    let url_prefix = format!(
        "https://github.com/{}/releases/download/{tag}/",
        repo.github_repo()
    );
    for (path, content) in &files {
        if content.contains(PENDING) {
            return Err(format!("Manifest '{path}' still contains {PENDING}."));
        }
        if !path.ends_with(".nuspec") && !content.contains(&url_prefix) {
            return Err(format!(
                "Manifest '{path}' does not reference expected URL prefix '{url_prefix}'."
            ));
        }
    }
    Ok(files)
}

pub(crate) fn resolve_latest_release_tag(repo: TrinityRepo) -> Result<String, String> {
    let mut cmd = Command::new("gh");
    cmd.args([
        "api",
        &format!("repos/{}/releases?per_page=15", repo.github_repo()),
        "--jq",
        r#"[.[] | select(.draft == false and (.tag_name | test("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$")))] | .[0].tag_name // """#,
    ]);
    let out = run_checked(
        &mut cmd,
        &format!("gh api latest release for {}", repo.github_repo()),
    )?;
    let tag = out.trim();
    if tag.is_empty() {
        return Err(format!(
            "No published v* release found for {}.",
            repo.github_repo()
        ));
    }
    Ok(tag.to_owned())
}

fn print_usage() {
    println!(
        "Usage: cargo xtask release publish-manifests --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all> [--tag <v...>] [options]"
    );
    println!("Options:");
    println!("  --dry-run                  Download, verify, and print manifest digests");
    println!("  --skip-sig-verify          Skip ssh-keygen SSHSIG verification");
    println!(
        "  --packages-repo <owner/name> Target packages repository (default: {DEFAULT_PACKAGES_REPO})"
    );
    println!("  --allowed-signers <path>   Allowed signers file (default: .srx/allowed_signers)");
    println!("  --worktree-root <dir>      Temporary clone parent directory");
    println!("  --user-name <name>         Repo-local git user.name");
    println!("  --user-email <email>       Repo-local git user.email");
}

pub fn run_publish_manifests(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut repo_arg: Option<String> = None;
    let mut tag_arg: Option<String> = None;
    let mut dry_run = false;
    let mut skip_sig_verify = false;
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
                return Ok(());
            }
            "--repo" => repo_arg = Some(next_val(args, &mut i, "--repo")?.to_owned()),
            "--tag" => tag_arg = Some(next_val(args, &mut i, "--tag")?.to_owned()),
            "--dry-run" => dry_run = true,
            "--skip-sig-verify" => skip_sig_verify = true,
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
            other => return Err(format!("Unknown publish-manifests argument '{other}'.")),
        }
        i += 1;
    }

    let raw_repo = repo_arg.ok_or_else(|| "Missing required flag --repo.".to_owned())?;
    let repos: Vec<TrinityRepo> = if raw_repo.trim() == "all" {
        if tag_arg.is_some() {
            return Err("--tag cannot be combined with --repo all.".to_owned());
        }
        ALL_REPOS.to_vec()
    } else {
        vec![TrinityRepo::parse(&raw_repo)?]
    };

    fs::create_dir_all(&worktree_root).map_err(|e| {
        format!(
            "Cannot create worktree root {}: {e}",
            worktree_root.display()
        )
    })?;
    let seq = taps::NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage = worktree_root.join(format!(
        "srx-publish-manifests-{}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&stage)
        .map_err(|e| format!("Cannot create staging dir {}: {e}", stage.display()))?;
    let _guard = TempDirGuard {
        path: stage.clone(),
    };

    let signers_text = crate::dispatch::read_regular_utf8_capped(&allowed_signers, 64 * 1024)
        .map_err(|e| {
            format!(
                "Cannot read allowed signers {}: {e}",
                allowed_signers.display()
            )
        })?;

    let mut all_files = BTreeMap::new();
    let mut tags_summary = Vec::new();
    for repo in &repos {
        let tag = match &tag_arg {
            Some(t) => t.clone(),
            None => resolve_latest_release_tag(*repo)?,
        };
        let parsed = parse_trinity_tag(&tag)?;
        let sums = taps::download_and_verify_release_sums(
            *repo,
            &parsed,
            &stage.join(repo.slug()),
            &allowed_signers,
            skip_sig_verify,
        )?;
        let tool_files = render_tool_manifests(*repo, &parsed, &sums)?;
        all_files.extend(tool_files);
        tags_summary.push(format!("{}@{}", repo.slug(), parsed.tag));
    }

    all_files.insert("flake.nix".to_owned(), render_unified_flake());
    all_files.insert(
        "install.sh".to_owned(),
        installers::render_install_sh(&signers_text),
    );
    all_files.insert(
        "install.ps1".to_owned(),
        installers::render_install_ps1(&signers_text),
    );
    all_files.insert(".srx/allowed_signers".to_owned(), signers_text);

    if dry_run {
        println!("DRY-RUN: {} ({})", packages_repo, tags_summary.join(", "));
        for (path, content) in &all_files {
            println!(
                "  {} {} ({} B, sha256:{})",
                packages_repo,
                path,
                content.len(),
                &sha256_hex(content.as_bytes())[..16]
            );
        }
        return Ok(());
    }

    let commit_msg = if repos.len() == 1 {
        format!("chore(packages): sync {}", tags_summary[0])
    } else {
        "chore(packages): sync all 7 Tantrh releases and installers".to_owned()
    };
    taps::publish_repo_files(
        &packages_repo,
        &stage.join("packages"),
        &all_files,
        &commit_msg,
        user_name.as_deref(),
        user_email.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_sums(stem: &str, version: &str) -> BTreeMap<String, String> {
        let mut sums = BTreeMap::new();
        for (suffix, ch) in [
            ("aarch64-apple-darwin.tar.gz", 'a'),
            ("x86_64-apple-darwin.tar.gz", 'b'),
            ("x86_64-unknown-linux-gnu.tar.gz", 'c'),
            ("aarch64-unknown-linux-gnu.tar.gz", 'd'),
            ("x86_64-pc-windows-msvc.zip", 'e'),
            ("aarch64-pc-windows-msvc.zip", 'f'),
        ] {
            sums.insert(
                format!("{stem}-v{version}-{suffix}"),
                std::iter::repeat_n(ch, 64).collect(),
            );
        }
        sums
    }

    #[test]
    fn renders_all_seven_repos_without_pending() {
        for repo in ALL_REPOS {
            let spec = spec_for(*repo);
            let parsed = parse_trinity_tag("v0.0.1-r1").unwrap_or_else(|e| panic!("tag: {e}"));
            let sums = fake_sums(spec.archive_stem, &parsed.version);
            let files = render_tool_manifests(*repo, &parsed, &sums)
                .unwrap_or_else(|e| panic!("{}: {e}", repo.slug()));
            assert_eq!(files.len(), 6, "expected 6 files for {}", repo.slug());
            for (path, content) in &files {
                assert!(!content.contains(PENDING), "pending in {path}");
                if path.ends_with(".yaml") {
                    assert!(content.contains("ManifestVersion: 1.6.0"));
                    assert!(content.contains("EEEEEEEE"));
                    assert!(content.contains("FFFFFFFF"));
                }
            }
        }
    }

    #[test]
    fn unified_flake_exposes_all_seven_packages() {
        let flake = render_unified_flake();
        for pkg in [
            "sharbh",
            "shulni",
            "prangri",
            "mandrh",
            "srx-gateway",
            "srx-hub",
            "cagebench",
        ] {
            assert!(
                flake.contains(&format!("{pkg} = pkgs.callPackage ./nix/{pkg}.nix {{}};")),
                "missing flake package {pkg}"
            );
        }
    }

    #[test]
    fn winget_matches_exact_windows_zip_entry_paths() {
        let parsed = parse_trinity_tag("v0.0.1").unwrap_or_else(|e| panic!("tag: {e}"));
        let mandrh_files =
            render_tool_manifests(TrinityRepo::Mandrh, &parsed, &fake_sums("mandrh", "0.0.1"))
                .unwrap_or_else(|e| panic!("mandrh: {e}"));
        let wg = mandrh_files
            .get("winget/manifests/t/Tantrh/Mandrh/0.0.1/Tantrh.Mandrh.yaml")
            .unwrap_or_else(|| panic!("missing mandrh winget"));
        assert!(wg.contains("RelativeFilePath: bin/mn.exe"));

        let gw_files = render_tool_manifests(
            TrinityRepo::Gateway,
            &parsed,
            &fake_sums("gateway", "0.0.1"),
        )
        .unwrap_or_else(|e| panic!("gateway: {e}"));
        let gw_wg = gw_files
            .get("winget/manifests/t/Tantrh/SrxGateway/0.0.1/Tantrh.SrxGateway.yaml")
            .unwrap_or_else(|| panic!("missing gateway winget"));
        assert!(gw_wg.contains("RelativeFilePath: bin/srx-gateway.exe"));
    }

    #[test]
    fn winget_uses_msi_for_sharbh_when_present() {
        let parsed = parse_trinity_tag("v0.0.1-r6").unwrap_or_else(|e| panic!("tag: {e}"));
        let mut sums = fake_sums("sharbh-cli", "0.0.1");
        sums.insert(
            "sharbh-v0.0.1-x86_64-pc-windows-msvc.msi".to_owned(),
            std::iter::repeat_n('1', 64).collect(),
        );
        sums.insert(
            "sharbh-v0.0.1-aarch64-pc-windows-msvc.msi".to_owned(),
            std::iter::repeat_n('2', 64).collect(),
        );
        let files = render_tool_manifests(TrinityRepo::Sharbh, &parsed, &sums)
            .unwrap_or_else(|e| panic!("sharbh: {e}"));
        let wg = files
            .get("winget/manifests/t/Tantrh/Sharbh/0.0.1/Tantrh.Sharbh.yaml")
            .unwrap_or_else(|| panic!("missing sharbh winget"));
        assert!(wg.contains("InstallerType: wix"));
        assert!(wg.contains("11111111"));
        assert!(wg.contains("22222222"));
    }
}
