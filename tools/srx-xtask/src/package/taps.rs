use super::manifests::{self, ArtifactEntry};
use crate::release::parse_semver;
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const DEFAULT_TAP_REPO: &str = "Tantrh/homebrew-tap";
pub(crate) const DEFAULT_BUCKET_REPO: &str = "Tantrh/scoop-bucket";
const PENDING: &str = "<SHA256_PENDING>";
pub(crate) const MAX_SUMS_BYTES: u64 = 1024 * 1024;

pub(crate) static NEXT_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrinityRepo {
    Sharbh,
    Shulni,
    Prangri,
    Mandrh,
    Gateway,
    Hub,
    Cagebench,
}

impl TrinityRepo {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "sharbh" => Ok(Self::Sharbh),
            "shulni" => Ok(Self::Shulni),
            "prangri" => Ok(Self::Prangri),
            "mandrh" => Ok(Self::Mandrh),
            "gateway" => Ok(Self::Gateway),
            "hub" => Ok(Self::Hub),
            "cagebench" => Ok(Self::Cagebench),
            other => Err(format!(
                "Unsupported repo '{other}'. Expected sharbh, shulni, prangri, mandrh, gateway, hub, or cagebench."
            )),
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Sharbh => "sharbh",
            Self::Shulni => "shulni",
            Self::Prangri => "prangri",
            Self::Mandrh => "mandrh",
            Self::Gateway => "gateway",
            Self::Hub => "hub",
            Self::Cagebench => "cagebench",
        }
    }

    pub const fn principal(self) -> &'static str {
        match self {
            Self::Sharbh => "sarvex@sharbh",
            Self::Shulni => "sarvex@shulni",
            Self::Prangri => "sarvex@prangri",
            Self::Mandrh => "sarvex@mandrh",
            Self::Gateway => "sarvex@gateway",
            Self::Hub => "sarvex@hub",
            Self::Cagebench => "sarvex@cagebench",
        }
    }

    pub const fn github_repo(self) -> &'static str {
        match self {
            Self::Sharbh => "Tantrh/sharbh",
            Self::Shulni => "Tantrh/shulni",
            Self::Prangri => "Tantrh/prangri",
            Self::Mandrh => "Tantrh/mandrh",
            Self::Gateway => "Tantrh/gateway",
            Self::Hub => "Tantrh/hub",
            Self::Cagebench => "Tantrh/cagebench",
        }
    }

    pub const fn base_class(self) -> &'static str {
        match self {
            Self::Sharbh => "Sharbh",
            Self::Shulni => "Shulni",
            Self::Prangri => "Prangri",
            Self::Mandrh => "Mandrh",
            Self::Gateway => "SrxGateway",
            Self::Hub => "SrxHub",
            Self::Cagebench => "Cagebench",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTag {
    pub tag: String,
    pub version: String,
    pub channel: &'static str,
}

#[derive(Debug, Clone)]
pub struct RenderedTaps {
    pub homebrew: BTreeMap<String, String>,
    pub scoop: BTreeMap<String, String>,
}

pub(crate) struct TempDirGuard {
    pub(crate) path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct PublishOpts {
    repos: Vec<TrinityRepo>,
    tag: Option<String>,
    dry_run: bool,
    skip_sig_verify: bool,
    tap_repo: String,
    bucket_repo: String,
    allowed_signers: PathBuf,
    worktree_root: PathBuf,
    user_name: Option<String>,
    user_email: Option<String>,
}

pub fn validate_repo_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(format!(
            "Invalid GitHub repository slug '{trimmed}'. Expected owner/name."
        ));
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return Err(format!(
            "Invalid GitHub repository slug '{trimmed}'. Expected owner/name."
        ));
    }
    let valid_part = |s: &str| {
        s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(format!(
            "Invalid GitHub repository slug '{trimmed}'. Use ASCII letters, digits, '.', '-', or '_'."
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn parse_trinity_tag(raw: &str) -> Result<ParsedTag, String> {
    let tag = raw.trim();
    if tag.is_empty()
        || !tag.starts_with('v')
        || tag.contains("..")
        || tag.contains('/')
        || tag.contains('\\')
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(format!(
            "Invalid release tag '{tag}'. Expected v<semver> or v<semver>-r<N>."
        ));
    }
    let rest = &tag[1..];
    let version = strip_checkpoint_suffix(rest);
    parse_semver(version)
        .map_err(|e| format!("Invalid version '{version}' in tag '{tag}': {e}"))?;
    let channel = manifests::channel_for_release(version, tag);
    Ok(ParsedTag {
        tag: tag.to_owned(),
        version: version.to_owned(),
        channel,
    })
}

fn strip_checkpoint_suffix(rest: &str) -> &str {
    if let Some((base, num)) = rest.rsplit_once("-r")
        && !base.is_empty()
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        return base;
    }
    rest
}

pub fn parse_sha256sums(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let Some((digest, raw_name)) = trimmed.split_once("  ") else {
            return Err(format!(
                "Invalid SHA256SUMS line {line_no}: expected '<64-hex>  <filename>'."
            ));
        };
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "Invalid SHA-256 digest on SHA256SUMS line {line_no}."
            ));
        }
        let name = raw_name.strip_prefix("./").unwrap_or(raw_name);
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains("..")
            || name.contains('/')
            || name.contains('\\')
            || name.chars().any(char::is_control)
        {
            return Err(format!(
                "Unsafe filename '{name}' on SHA256SUMS line {line_no}."
            ));
        }
        let lower = digest.to_ascii_lowercase();
        if map.insert(name.to_owned(), lower).is_some() {
            return Err(format!(
                "Duplicate filename '{name}' on SHA256SUMS line {line_no}."
            ));
        }
    }
    if map.is_empty() {
        return Err("SHA256SUMS contains no entries.".to_owned());
    }
    Ok(map)
}

pub(crate) fn require_hash<'a>(
    sums: &'a BTreeMap<String, String>,
    filename: &str,
) -> Result<&'a str, String> {
    sums.get(filename)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing required artifact '{filename}' in SHA256SUMS."))
}

fn channel_class_suffix(channel: &str) -> &'static str {
    match channel {
        "alpha" => "Alpha",
        "beta" => "Beta",
        "rc" => "Rc",
        _ => "",
    }
}

fn sums_to_entries(sums: &BTreeMap<String, String>) -> BTreeMap<String, ArtifactEntry> {
    sums.iter()
        .map(|(name, sha)| {
            let (kind, target) = manifests::classify_artifact(name);
            (
                name.clone(),
                ArtifactEntry {
                    name: name.clone(),
                    kind: kind.to_owned(),
                    target: target.to_owned(),
                    bytes: 0,
                    sha256: sha.clone(),
                },
            )
        })
        .collect()
}

fn render_shulni_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/shulni/releases/download/{tag}");
    let mac_arm = format!("shulni-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("shulni-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("shulni-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("shulni-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    Ok(format!(
        r#"class {class_name} < Formula
  desc "Shulni systems programming language compiler, LSP, and C11 bridge"
  homepage "https://shulni.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/srx-sn", "bin/sn-lsp", "bin/sn-bridge", "bin/sn-reg"
    (share/"shulni").install "share/shulni/stdlib" if (buildpath/"share/shulni/stdlib").directory?
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    system bin/"srx-sn", "--help"
    system bin/"sn-lsp", "--version"
    system bin/"sn-bridge", "--version"
    system bin/"sn-reg", "--version"
  end
end
"#,
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_arm_sha = require_hash(sums, &lin_arm)?,
        lin_x64_sha = require_hash(sums, &lin_x64)?,
    ))
}

fn render_shulni_scoop(
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/shulni/releases/download/{tag}");
    let x64_zip = format!("shulni-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("shulni-v{version}-aarch64-pc-windows-msvc.zip");

    Ok(format!(
        r#"{{
  "version": "{version}",
  "description": "Shulni systems programming language compiler, LSP, and C11 bridge",
  "homepage": "https://shulni.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "srx-sn.exe",
    "sn-lsp.exe",
    "sn-bridge.exe",
    "sn-reg.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "https://github.com/Tantrh/shulni/releases/download/v$version/shulni-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "https://github.com/Tantrh/shulni/releases/download/v$version/shulni-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = require_hash(sums, &x64_zip)?,
        arm64_sha = require_hash(sums, &arm64_zip)?,
    ))
}

fn render_prangri_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/prangri/releases/download/{tag}");
    let mac_arm = format!("prangri-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("prangri-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("prangri-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("prangri-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    Ok(format!(
        r#"class {class_name} < Formula
  desc "Prangri pure-Rust GUI toolkit, SBC renderer, and C11 ABI headers"
  homepage "https://prangri.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/srx-sbc", "bin/srx-gui"
    (include/"prangri").install Dir["include/prangri/*.h"]
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    system bin/"srx-sbc", "--version"
    system bin/"srx-gui", "--version"
  end
end
"#,
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_arm_sha = require_hash(sums, &lin_arm)?,
        lin_x64_sha = require_hash(sums, &lin_x64)?,
    ))
}

fn render_prangri_scoop(
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/prangri/releases/download/{tag}");
    let x64_zip = format!("prangri-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("prangri-v{version}-aarch64-pc-windows-msvc.zip");

    Ok(format!(
        r#"{{
  "version": "{version}",
  "description": "Prangri pure-Rust GUI toolkit, SBC renderer, and C11 ABI headers",
  "homepage": "https://prangri.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "srx-sbc.exe",
    "srx-gui.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "https://github.com/Tantrh/prangri/releases/download/v$version/prangri-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "https://github.com/Tantrh/prangri/releases/download/v$version/prangri-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = require_hash(sums, &x64_zip)?,
        arm64_sha = require_hash(sums, &arm64_zip)?,
    ))
}

fn render_mandrh_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/mandrh/releases/download/{tag}");
    let mac_arm = format!("mandrh-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("mandrh-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("mandrh-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("mandrh-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    Ok(format!(
        r##"class {class_name} < Formula
  desc "Mandrh capability-isolated Agentic Operating System lifecycle CLI"
  homepage "https://mandrh.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/mn"
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/mn --version")
    system bin/"mn", "doctor", "--json"
  end
end
"##,
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_arm_sha = require_hash(sums, &lin_arm)?,
        lin_x64_sha = require_hash(sums, &lin_x64)?,
    ))
}

fn render_mandrh_scoop(
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/mandrh/releases/download/{tag}");
    let x64_zip = format!("mandrh-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("mandrh-v{version}-aarch64-pc-windows-msvc.zip");

    Ok(format!(
        r#"{{
  "version": "{version}",
  "description": "Mandrh capability-isolated Agentic Operating System lifecycle CLI",
  "homepage": "https://mandrh.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "bin/mn.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "https://github.com/Tantrh/mandrh/releases/download/v$version/mandrh-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "https://github.com/Tantrh/mandrh/releases/download/v$version/mandrh-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = require_hash(sums, &x64_zip)?,
        arm64_sha = require_hash(sums, &arm64_zip)?,
    ))
}

fn render_gateway_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/gateway/releases/download/{tag}");
    let mac_arm = format!("gateway-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("gateway-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("gateway-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("gateway-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    Ok(format!(
        r##"class {class_name} < Formula
  desc "Pure-Rust blind-streaming inference router for Sharbh"
  homepage "https://sharbh.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/srx-gateway"
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/srx-gateway --version")
    system bin/"srx-gateway", "--help"
  end
end
"##,
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_arm_sha = require_hash(sums, &lin_arm)?,
        lin_x64_sha = require_hash(sums, &lin_x64)?,
    ))
}

fn render_gateway_scoop(
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/gateway/releases/download/{tag}");
    let x64_zip = format!("gateway-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("gateway-v{version}-aarch64-pc-windows-msvc.zip");

    Ok(format!(
        r#"{{
  "version": "{version}",
  "description": "Pure-Rust blind-streaming inference router for Sharbh",
  "homepage": "https://sharbh.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "bin/srx-gateway.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "https://github.com/Tantrh/gateway/releases/download/v$version/gateway-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "https://github.com/Tantrh/gateway/releases/download/v$version/gateway-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = require_hash(sums, &x64_zip)?,
        arm64_sha = require_hash(sums, &arm64_zip)?,
    ))
}

fn render_hub_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/hub/releases/download/{tag}");
    let mac_arm = format!("hub-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("hub-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("hub-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("hub-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    Ok(format!(
        r##"class {class_name} < Formula
  desc "Static TUF and DSSE signed catalog tool for Sharbh Hub"
  homepage "https://hub.sharbh.dev"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/srx-hub"
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/srx-hub --version")
    system bin/"srx-hub", "--help"
  end
end
"##,
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_arm_sha = require_hash(sums, &lin_arm)?,
        lin_x64_sha = require_hash(sums, &lin_x64)?,
    ))
}

fn render_hub_scoop(
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/hub/releases/download/{tag}");
    let x64_zip = format!("hub-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("hub-v{version}-aarch64-pc-windows-msvc.zip");

    Ok(format!(
        r#"{{
  "version": "{version}",
  "description": "Static TUF and DSSE signed catalog tool for Sharbh Hub",
  "homepage": "https://hub.sharbh.dev",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "bin/srx-hub.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "https://github.com/Tantrh/hub/releases/download/v$version/hub-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "https://github.com/Tantrh/hub/releases/download/v$version/hub-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = require_hash(sums, &x64_zip)?,
        arm64_sha = require_hash(sums, &arm64_zip)?,
    ))
}

fn render_cagebench_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/cagebench/releases/download/{tag}");
    let mac_arm = format!("cagebench-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("cagebench-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("cagebench-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("cagebench-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    Ok(format!(
        r##"class {class_name} < Formula
  desc "Open-source ADE default confinement and MCP boundary benchmark"
  homepage "https://tantrh.com"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/cagebench"
    (share/"cagebench").install "adapters", "tasks", "disputes", "paper"
    doc.install "LICENSE", "LICENSE-CODE", "LICENSE-DATA", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/cagebench --version")
    system bin/"cagebench", "self-test", "--json"
  end
end
"##,
        mac_arm_sha = require_hash(sums, &mac_arm)?,
        mac_x64_sha = require_hash(sums, &mac_x64)?,
        lin_arm_sha = require_hash(sums, &lin_arm)?,
        lin_x64_sha = require_hash(sums, &lin_x64)?,
    ))
}

fn render_cagebench_scoop(
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> Result<String, String> {
    let base = format!("https://github.com/Tantrh/cagebench/releases/download/{tag}");
    let x64_zip = format!("cagebench-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("cagebench-v{version}-aarch64-pc-windows-msvc.zip");

    Ok(format!(
        r#"{{
  "version": "{version}",
  "description": "Open-source ADE default confinement and MCP boundary benchmark",
  "homepage": "https://tantrh.com",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "bin/cagebench.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "https://github.com/Tantrh/cagebench/releases/download/v$version/cagebench-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "https://github.com/Tantrh/cagebench/releases/download/v$version/cagebench-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = require_hash(sums, &x64_zip)?,
        arm64_sha = require_hash(sums, &arm64_zip)?,
    ))
}

fn validate_rendered(repo: TrinityRepo, tag: &str, rendered: &RenderedTaps) -> Result<(), String> {
    let url_prefix = format!(
        "https://github.com/{}/releases/download/{tag}/",
        repo.github_repo()
    );
    for (rel_path, content) in rendered.homebrew.iter().chain(rendered.scoop.iter()) {
        if content.contains(PENDING) {
            return Err(format!(
                "Rendered manifest '{rel_path}' still contains {PENDING}."
            ));
        }
        if !content.contains(&url_prefix) {
            return Err(format!(
                "Rendered manifest '{rel_path}' does not reference '{url_prefix}'."
            ));
        }
        if rel_path.starts_with("Casks/") && content.contains("verified:") {
            return Err(format!(
                "Rendered cask '{rel_path}' contains deprecated verified: parameter."
            ));
        }
    }
    Ok(())
}

pub fn render_trinity_manifests(
    repo: TrinityRepo,
    parsed: &ParsedTag,
    sums: &BTreeMap<String, String>,
) -> Result<RenderedTaps, String> {
    let v = parsed.version.as_str();
    let tag = parsed.tag.as_str();
    let ch = parsed.channel;
    let mut homebrew = BTreeMap::new();
    let mut scoop = BTreeMap::new();

    match repo {
        TrinityRepo::Sharbh => {
            let entries = sums_to_entries(sums);
            homebrew.insert(
                "Formula/sharbh.rb".to_owned(),
                manifests::render_homebrew_formula_for_tag(repo.base_class(), v, tag, &entries),
            );
            homebrew.insert(
                "Formula/sharbh-icons.rb".to_owned(),
                manifests::render_homebrew_icons_formula_for_tag(v, tag, &entries),
            );
            homebrew.insert(
                "Casks/sharbh.rb".to_owned(),
                manifests::render_homebrew_cask_for_tag("sharbh", v, tag, &entries),
            );
            homebrew.insert(
                "Casks/font-sharbh-nerd-font.rb".to_owned(),
                manifests::render_homebrew_font_cask_for_tag(v, tag, &entries),
            );
            let scoop_json = manifests::render_scoop_manifest_for_tag(v, tag, &entries);
            scoop.insert("bucket/sharbh.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("sharbh-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    manifests::render_homebrew_formula_for_tag(&class_name, v, tag, &entries),
                );
                homebrew.insert(
                    format!("Casks/{token}.rb"),
                    manifests::render_homebrew_cask_for_tag(&token, v, tag, &entries),
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
        TrinityRepo::Shulni => {
            homebrew.insert(
                "Formula/shulni.rb".to_owned(),
                render_shulni_formula(repo.base_class(), v, tag, sums)?,
            );
            let scoop_json = render_shulni_scoop(v, tag, sums)?;
            scoop.insert("bucket/shulni.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("shulni-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    render_shulni_formula(&class_name, v, tag, sums)?,
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
        TrinityRepo::Prangri => {
            homebrew.insert(
                "Formula/prangri.rb".to_owned(),
                render_prangri_formula(repo.base_class(), v, tag, sums)?,
            );
            let scoop_json = render_prangri_scoop(v, tag, sums)?;
            scoop.insert("bucket/prangri.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("prangri-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    render_prangri_formula(&class_name, v, tag, sums)?,
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
        TrinityRepo::Mandrh => {
            homebrew.insert(
                "Formula/mandrh.rb".to_owned(),
                render_mandrh_formula(repo.base_class(), v, tag, sums)?,
            );
            let scoop_json = render_mandrh_scoop(v, tag, sums)?;
            scoop.insert("bucket/mandrh.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("mandrh-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    render_mandrh_formula(&class_name, v, tag, sums)?,
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
        TrinityRepo::Gateway => {
            homebrew.insert(
                "Formula/srx-gateway.rb".to_owned(),
                render_gateway_formula(repo.base_class(), v, tag, sums)?,
            );
            let scoop_json = render_gateway_scoop(v, tag, sums)?;
            scoop.insert("bucket/srx-gateway.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("srx-gateway-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    render_gateway_formula(&class_name, v, tag, sums)?,
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
        TrinityRepo::Hub => {
            homebrew.insert(
                "Formula/srx-hub.rb".to_owned(),
                render_hub_formula(repo.base_class(), v, tag, sums)?,
            );
            let scoop_json = render_hub_scoop(v, tag, sums)?;
            scoop.insert("bucket/srx-hub.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("srx-hub-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    render_hub_formula(&class_name, v, tag, sums)?,
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
        TrinityRepo::Cagebench => {
            homebrew.insert(
                "Formula/cagebench.rb".to_owned(),
                render_cagebench_formula(repo.base_class(), v, tag, sums)?,
            );
            let scoop_json = render_cagebench_scoop(v, tag, sums)?;
            scoop.insert("bucket/cagebench.json".to_owned(), scoop_json.clone());
            if ch != "stable" {
                let class_name = format!("{}{}", repo.base_class(), channel_class_suffix(ch));
                let token = format!("cagebench-{ch}");
                homebrew.insert(
                    format!("Formula/{token}.rb"),
                    render_cagebench_formula(&class_name, v, tag, sums)?,
                );
                scoop.insert(format!("bucket/{token}.json"), scoop_json);
            }
        }
    }

    let rendered = RenderedTaps { homebrew, scoop };
    validate_rendered(repo, tag, &rendered)?;
    Ok(rendered)
}

pub(crate) fn default_worktree_root() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home).join("Knowledge").join("worktrees");
        if candidate.is_dir() {
            return candidate;
        }
    }
    std::env::temp_dir()
}

pub(crate) fn read_git_config_value(repo_root: &Path, key: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["config", "--get", key])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub(crate) fn next_val<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}."))
}

fn print_usage() {
    println!(
        "Usage: cargo xtask release publish-taps --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all> [--tag <v...>] [options]"
    );
    println!("Options:");
    println!("  --dry-run                  Download, verify, and print rendered manifest digests");
    println!("  --skip-sig-verify          Skip ssh-keygen SSHSIG verification");
    println!("  --tap-repo <owner/name>    Homebrew tap repository (default: {DEFAULT_TAP_REPO})");
    println!(
        "  --bucket-repo <owner/name> Scoop bucket repository (default: {DEFAULT_BUCKET_REPO})"
    );
    println!("  --allowed-signers <path>   Allowed signers file (default: .srx/allowed_signers)");
    println!("  --worktree-root <dir>      Temporary clone parent directory");
    println!("  --user-name <name>         Repo-local git user.name for tap/bucket commits");
    println!("  --user-email <email>       Repo-local git user.email for tap/bucket commits");
}

fn parse_opts(repo_root: &Path, args: &[String]) -> Result<Option<PublishOpts>, String> {
    let mut repo_arg: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut dry_run = false;
    let mut skip_sig_verify = false;
    let mut tap_repo = DEFAULT_TAP_REPO.to_owned();
    let mut bucket_repo = DEFAULT_BUCKET_REPO.to_owned();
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
            "--tap-repo" => tap_repo = validate_repo_slug(next_val(args, &mut i, "--tap-repo")?)?,
            "--bucket-repo" => {
                bucket_repo = validate_repo_slug(next_val(args, &mut i, "--bucket-repo")?)?;
            }
            "--allowed-signers" => {
                allowed_signers = PathBuf::from(next_val(args, &mut i, "--allowed-signers")?);
            }
            "--worktree-root" => {
                worktree_root = PathBuf::from(next_val(args, &mut i, "--worktree-root")?);
            }
            "--user-name" => user_name = Some(next_val(args, &mut i, "--user-name")?.to_owned()),
            "--user-email" => user_email = Some(next_val(args, &mut i, "--user-email")?.to_owned()),
            other => return Err(format!("Unknown publish-taps argument '{other}'.")),
        }
        i += 1;
    }

    let raw_repo = repo_arg.ok_or_else(|| {
        "Missing required flag --repo <sharbh|shulni|prangri|mandrh|gateway|hub|cagebench|all>."
            .to_owned()
    })?;
    let repos = if raw_repo.trim() == "all" {
        if tag.is_some() {
            return Err("--tag cannot be combined with --repo all.".to_owned());
        }
        super::distros::ALL_REPOS.to_vec()
    } else {
        vec![TrinityRepo::parse(&raw_repo)?]
    };

    Ok(Some(PublishOpts {
        repos,
        tag,
        dry_run,
        skip_sig_verify,
        tap_repo,
        bucket_repo,
        allowed_signers,
        worktree_root,
        user_name,
        user_email,
    }))
}

pub(crate) fn run_checked(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("Failed to run {label}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "{label} failed ({}): {}{}",
            out.status,
            stderr.trim(),
            if stderr.trim().is_empty() && !stdout.trim().is_empty() {
                stdout.trim()
            } else {
                ""
            }
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn verify_sha256sums_sig(
    allowed_signers: &Path,
    principal: &str,
    sums_path: &Path,
    sig_path: &Path,
) -> Result<(), String> {
    if !allowed_signers.is_file() {
        return Err(format!(
            "Allowed signers file not found: {}",
            allowed_signers.display()
        ));
    }
    let sums_file = OpenOptions::new()
        .read(true)
        .open(sums_path)
        .map_err(|e| format!("Cannot open {}: {e}", sums_path.display()))?;
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(["-Y", "verify", "-f"])
        .arg(allowed_signers)
        .args(["-I", principal, "-n", "file", "-s"])
        .arg(sig_path)
        .stdin(Stdio::from(sums_file));
    run_checked(&mut cmd, "ssh-keygen -Y verify")?;
    Ok(())
}

pub(crate) fn download_and_verify_release_sums(
    repo: TrinityRepo,
    parsed: &ParsedTag,
    rel_dir: &Path,
    allowed_signers: &Path,
    skip_sig_verify: bool,
) -> Result<BTreeMap<String, String>, String> {
    fs::create_dir_all(rel_dir).map_err(|e| format!("Cannot create {}: {e}", rel_dir.display()))?;

    let mut dl = Command::new("gh");
    dl.args([
        "release",
        "download",
        &parsed.tag,
        "--repo",
        repo.github_repo(),
    ])
    .arg("-D")
    .arg(rel_dir)
    .args(["--clobber", "-p", "SHA256SUMS", "-p", "SHA256SUMS.sig"]);
    run_checked(
        &mut dl,
        &format!("gh release download {} {}", repo.github_repo(), parsed.tag),
    )?;

    let sums_path = rel_dir.join("SHA256SUMS");
    let sig_path = rel_dir.join("SHA256SUMS.sig");
    let meta = fs::symlink_metadata(&sums_path)
        .map_err(|e| format!("Cannot stat {}: {e}", sums_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > MAX_SUMS_BYTES {
        return Err("SHA256SUMS must be a regular file under 1 MiB.".to_owned());
    }

    if !skip_sig_verify {
        verify_sha256sums_sig(allowed_signers, repo.principal(), &sums_path, &sig_path)?;
        println!(
            "VERIFIED: SSHSIG valid for {} ({} {})",
            repo.principal(),
            repo.github_repo(),
            parsed.tag
        );
    }

    let sums_text = crate::dispatch::read_regular_utf8_capped(&sums_path, 4 * 1024 * 1024)
        .map_err(|e| format!("Cannot read {}: {e}", sums_path.display()))?;
    parse_sha256sums(&sums_text)
}

pub(crate) fn publish_repo_files(
    target_repo: &str,
    clone_dir: &Path,
    files: &BTreeMap<String, String>,
    commit_msg: &str,
    user_name: Option<&str>,
    user_email: Option<&str>,
) -> Result<(), String> {
    let mut clone = Command::new("gh");
    clone.args(["repo", "clone", target_repo]).arg(clone_dir);
    run_checked(&mut clone, &format!("gh repo clone {target_repo}"))?;

    if let Some(name) = user_name {
        let mut cfg = Command::new("git");
        cfg.arg("-C")
            .arg(clone_dir)
            .args(["config", "user.name", name]);
        run_checked(&mut cfg, "git config user.name")?;
    }
    if let Some(email) = user_email {
        let mut cfg = Command::new("git");
        cfg.arg("-C")
            .arg(clone_dir)
            .args(["config", "user.email", email]);
        run_checked(&mut cfg, "git config user.email")?;
    }

    let mut paths: Vec<&str> = Vec::with_capacity(files.len());
    for (rel, content) in files {
        let dest = clone_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
        }
        manifests::write_atomic_nofollow(&dest, content.as_bytes())?;
        paths.push(rel.as_str());
    }

    let mut status_cmd = Command::new("git");
    status_cmd
        .arg("-C")
        .arg(clone_dir)
        .args(["status", "--porcelain"]);
    let status_out = run_checked(&mut status_cmd, "git status --porcelain")?;
    if status_out.trim().is_empty() {
        println!("UNCHANGED: {target_repo} ({commit_msg})");
        return Ok(());
    }

    let mut add = Command::new("git");
    add.arg("-C").arg(clone_dir).args(["add", "--"]);
    for rel in &paths {
        add.arg(rel);
    }
    run_checked(&mut add, "git add")?;

    let mut commit = Command::new("git");
    commit
        .arg("-C")
        .arg(clone_dir)
        .args(["commit", "-s", "-S", "-m", commit_msg]);
    run_checked(&mut commit, "git commit -s -S")?;

    let mut push = Command::new("git");
    push.arg("-C")
        .arg(clone_dir)
        .args(["push", "origin", "main"]);
    run_checked(&mut push, &format!("git push {target_repo}"))?;

    let mut rev = Command::new("git");
    rev.arg("-C").arg(clone_dir).args(["rev-parse", "HEAD"]);
    let sha = run_checked(&mut rev, "git rev-parse HEAD")?
        .trim()
        .to_owned();

    let mut verify = Command::new("gh");
    verify.args([
        "api",
        &format!("repos/{target_repo}/commits/{sha}"),
        "--jq",
        ".commit.verification.verified",
    ]);
    let verified = run_checked(&mut verify, "gh api verify commit signature")?;
    if verified.trim() != "true" {
        return Err(format!(
            "Published commit {sha} in {target_repo} is not verified (got '{}').",
            verified.trim()
        ));
    }
    println!("PUBLISHED: {target_repo} {sha} ({commit_msg}, verified: true)");
    Ok(())
}

pub fn run_publish_taps(repo_root: &Path, args: &[String]) -> Result<(), String> {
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
        .join(format!("srx-publish-taps-{}-{seq}", std::process::id()));
    fs::create_dir_all(&stage)
        .map_err(|e| format!("Cannot create staging dir {}: {e}", stage.display()))?;
    let _guard = TempDirGuard {
        path: stage.clone(),
    };

    let mut homebrew_files = BTreeMap::new();
    let mut scoop_files = BTreeMap::new();
    let mut tags_summary = Vec::new();

    for repo in &opts.repos {
        let tag = match &opts.tag {
            Some(t) => t.clone(),
            None => super::distros::resolve_latest_release_tag(*repo)?,
        };
        let parsed = parse_trinity_tag(&tag)?;
        let sums = download_and_verify_release_sums(
            *repo,
            &parsed,
            &stage.join(repo.slug()),
            &opts.allowed_signers,
            opts.skip_sig_verify,
        )?;
        let rendered = render_trinity_manifests(*repo, &parsed, &sums)?;
        homebrew_files.extend(rendered.homebrew);
        scoop_files.extend(rendered.scoop);
        tags_summary.push(format!("{}@{}", repo.slug(), parsed.tag));
    }

    if opts.dry_run {
        println!("DRY-RUN: {}", tags_summary.join(", "));
        for (path, content) in &homebrew_files {
            println!(
                "  {} {} ({} B, sha256:{})",
                opts.tap_repo,
                path,
                content.len(),
                &sha256_hex(content.as_bytes())[..16]
            );
        }
        for (path, content) in &scoop_files {
            println!(
                "  {} {} ({} B, sha256:{})",
                opts.bucket_repo,
                path,
                content.len(),
                &sha256_hex(content.as_bytes())[..16]
            );
        }
        return Ok(());
    }

    let (tap_msg, bucket_msg) = if opts.repos.len() == 1 {
        (
            format!("chore(tap): sync {}", tags_summary[0]),
            format!("chore(bucket): sync {}", tags_summary[0]),
        )
    } else {
        (
            "chore(tap): sync all 7 Tantrh releases".to_owned(),
            "chore(bucket): sync all 7 Tantrh releases".to_owned(),
        )
    };
    publish_repo_files(
        &opts.tap_repo,
        &stage.join("homebrew-tap"),
        &homebrew_files,
        &tap_msg,
        opts.user_name.as_deref(),
        opts.user_email.as_deref(),
    )?;
    publish_repo_files(
        &opts.bucket_repo,
        &stage.join("scoop-bucket"),
        &scoop_files,
        &bucket_msg,
        opts.user_name.as_deref(),
        opts.user_email.as_deref(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_hex(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    #[test]
    fn parse_trinity_tag_handles_stable_prerelease_and_checkpoint() {
        let stable = parse_trinity_tag("v0.0.1").unwrap_or_else(|e| panic!("stable tag: {e}"));
        assert_eq!(stable.version, "0.0.1");
        assert_eq!(stable.channel, "stable");

        let ckpt = parse_trinity_tag("v0.0.1-r6").unwrap_or_else(|e| panic!("checkpoint tag: {e}"));
        assert_eq!(ckpt.tag, "v0.0.1-r6");
        assert_eq!(ckpt.version, "0.0.1");
        assert_eq!(ckpt.channel, "alpha");

        let rc = parse_trinity_tag("v0.1.0-rc.2").unwrap_or_else(|e| panic!("rc tag: {e}"));
        assert_eq!(rc.version, "0.1.0-rc.2");
        assert_eq!(rc.channel, "rc");

        assert!(parse_trinity_tag("0.0.1").is_err());
        assert!(parse_trinity_tag("v0.0.1/bad").is_err());
        assert!(parse_trinity_tag("v0.0.1..r1").is_err());
    }

    #[test]
    fn parse_sha256sums_validates_format_and_paths() {
        let h1 = fake_hex('a');
        let h2 = fake_hex('b');
        let text = format!("{h1}  foo.tar.gz\n{h2}  ./bar.zip\n\n");
        let parsed = parse_sha256sums(&text).unwrap_or_else(|e| panic!("valid sums: {e}"));
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["foo.tar.gz"], h1);
        assert_eq!(parsed["bar.zip"], h2);

        assert!(parse_sha256sums("deadbeef  bad.tar.gz\n").is_err());
        assert!(parse_sha256sums(&format!("{h1}  ../escape.tar.gz\n")).is_err());
        assert!(parse_sha256sums(&format!("{h1}  a.bin\n{h2}  a.bin\n")).is_err());
        assert!(parse_sha256sums("\n").is_err());
    }

    #[test]
    fn validate_repo_slug_rejects_bad_values() {
        assert_eq!(
            validate_repo_slug("Tantrh/homebrew-tap").ok().as_deref(),
            Some("Tantrh/homebrew-tap")
        );
        assert!(validate_repo_slug("homebrew-tap").is_err());
        assert!(validate_repo_slug("../evil").is_err());
        assert!(validate_repo_slug("a/b/c").is_err());
        assert!(validate_repo_slug("a/b;rm").is_err());
    }

    #[test]
    fn render_trinity_manifests_covers_all_three_repos() {
        let mut sums = BTreeMap::new();
        for name in [
            "sharbh-cli-v0.0.1-aarch64-apple-darwin.tar.gz",
            "sharbh-cli-v0.0.1-x86_64-apple-darwin.tar.gz",
            "sharbh-cli-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "sharbh-cli-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "sharbh-cli-v0.0.1-x86_64-pc-windows-msvc.zip",
            "sharbh-cli-v0.0.1-aarch64-pc-windows-msvc.zip",
            "sharbh-v0.0.1-macos-universal.dmg",
            "sharbh-fonts-v0.0.1.tar.gz",
            "sharbh-icons-v0.0.1.tar.gz",
            "shulni-v0.0.1-aarch64-apple-darwin.tar.gz",
            "shulni-v0.0.1-x86_64-apple-darwin.tar.gz",
            "shulni-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "shulni-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "shulni-v0.0.1-x86_64-pc-windows-msvc.zip",
            "shulni-v0.0.1-aarch64-pc-windows-msvc.zip",
            "prangri-v0.0.1-aarch64-apple-darwin.tar.gz",
            "prangri-v0.0.1-x86_64-apple-darwin.tar.gz",
            "prangri-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "prangri-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "prangri-v0.0.1-x86_64-pc-windows-msvc.zip",
            "prangri-v0.0.1-aarch64-pc-windows-msvc.zip",
            "mandrh-v0.0.1-aarch64-apple-darwin.tar.gz",
            "mandrh-v0.0.1-x86_64-apple-darwin.tar.gz",
            "mandrh-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "mandrh-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "mandrh-v0.0.1-x86_64-pc-windows-msvc.zip",
            "mandrh-v0.0.1-aarch64-pc-windows-msvc.zip",
            "gateway-v0.0.1-aarch64-apple-darwin.tar.gz",
            "gateway-v0.0.1-x86_64-apple-darwin.tar.gz",
            "gateway-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "gateway-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "gateway-v0.0.1-x86_64-pc-windows-msvc.zip",
            "gateway-v0.0.1-aarch64-pc-windows-msvc.zip",
            "hub-v0.0.1-aarch64-apple-darwin.tar.gz",
            "hub-v0.0.1-x86_64-apple-darwin.tar.gz",
            "hub-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "hub-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "hub-v0.0.1-x86_64-pc-windows-msvc.zip",
            "hub-v0.0.1-aarch64-pc-windows-msvc.zip",
            "cagebench-v0.0.3-aarch64-apple-darwin.tar.gz",
            "cagebench-v0.0.3-x86_64-apple-darwin.tar.gz",
            "cagebench-v0.0.3-aarch64-unknown-linux-gnu.tar.gz",
            "cagebench-v0.0.3-x86_64-unknown-linux-gnu.tar.gz",
            "cagebench-v0.0.3-x86_64-pc-windows-msvc.zip",
            "cagebench-v0.0.3-aarch64-pc-windows-msvc.zip",
        ] {
            sums.insert(name.to_owned(), fake_hex('1'));
        }

        let r6_tag = parse_trinity_tag("v0.0.1-r6").unwrap_or_else(|e| panic!("tag: {e}"));
        let sharbh = render_trinity_manifests(TrinityRepo::Sharbh, &r6_tag, &sums)
            .unwrap_or_else(|e| panic!("sharbh manifests: {e}"));
        assert_eq!(sharbh.homebrew.len(), 6);
        assert_eq!(sharbh.scoop.len(), 2);
        assert!(!sharbh.homebrew["Casks/sharbh.rb"].contains("verified:"));
        assert!(!sharbh.homebrew["Casks/font-sharbh-nerd-font.rb"].contains("verified:"));

        let stable_tag = parse_trinity_tag("v0.0.1").unwrap_or_else(|e| panic!("tag: {e}"));
        let shulni = render_trinity_manifests(TrinityRepo::Shulni, &stable_tag, &sums)
            .unwrap_or_else(|e| panic!("shulni manifests: {e}"));
        assert_eq!(shulni.homebrew.len(), 1);
        assert_eq!(shulni.scoop.len(), 1);
        assert!(shulni.homebrew.contains_key("Formula/shulni.rb"));

        let r3_tag = parse_trinity_tag("v0.0.1-r3").unwrap_or_else(|e| panic!("tag: {e}"));
        let prangri = render_trinity_manifests(TrinityRepo::Prangri, &r3_tag, &sums)
            .unwrap_or_else(|e| panic!("prangri manifests: {e}"));
        assert_eq!(prangri.homebrew.len(), 2);
        assert_eq!(prangri.scoop.len(), 2);
        assert!(prangri.homebrew.contains_key("Formula/prangri-alpha.rb"));

        let mandrh_repo =
            TrinityRepo::parse("mandrh").unwrap_or_else(|e| panic!("mandrh parse: {e}"));
        let mandrh_stable = render_trinity_manifests(mandrh_repo, &stable_tag, &sums)
            .unwrap_or_else(|e| panic!("mandrh stable manifests: {e}"));
        assert_eq!(mandrh_stable.homebrew.len(), 1);
        assert_eq!(mandrh_stable.scoop.len(), 1);
        assert!(mandrh_stable.homebrew["Formula/mandrh.rb"].contains("bin.install \"bin/mn\""));
        assert!(
            mandrh_stable.homebrew["Formula/mandrh.rb"]
                .contains("https://github.com/Tantrh/mandrh/releases/download/v0.0.1/")
        );
        assert!(mandrh_stable.scoop["bucket/mandrh.json"].contains("\"bin/mn.exe\""));

        let mandrh_alpha = render_trinity_manifests(mandrh_repo, &r3_tag, &sums)
            .unwrap_or_else(|e| panic!("mandrh alpha manifests: {e}"));
        assert_eq!(mandrh_alpha.homebrew.len(), 2);
        assert_eq!(mandrh_alpha.scoop.len(), 2);
        assert!(
            mandrh_alpha
                .homebrew
                .contains_key("Formula/mandrh-alpha.rb")
        );
        assert!(mandrh_alpha.scoop.contains_key("bucket/mandrh-alpha.json"));

        let gw = render_trinity_manifests(TrinityRepo::Gateway, &stable_tag, &sums)
            .unwrap_or_else(|e| panic!("gateway manifests: {e}"));
        assert!(gw.homebrew["Formula/srx-gateway.rb"].contains("bin.install \"bin/srx-gateway\""));
        assert!(gw.scoop["bucket/srx-gateway.json"].contains("\"bin/srx-gateway.exe\""));

        let hub = render_trinity_manifests(TrinityRepo::Hub, &stable_tag, &sums)
            .unwrap_or_else(|e| panic!("hub manifests: {e}"));
        assert!(hub.homebrew["Formula/srx-hub.rb"].contains("bin.install \"bin/srx-hub\""));
        assert!(hub.scoop["bucket/srx-hub.json"].contains("\"bin/srx-hub.exe\""));

        let cb_tag = parse_trinity_tag("v0.0.3").unwrap_or_else(|e| panic!("cb tag: {e}"));
        let cb = render_trinity_manifests(TrinityRepo::Cagebench, &cb_tag, &sums)
            .unwrap_or_else(|e| panic!("cagebench manifests: {e}"));
        assert!(cb.homebrew["Formula/cagebench.rb"].contains("bin.install \"bin/cagebench\""));
        assert!(cb.scoop["bucket/cagebench.json"].contains("\"bin/cagebench.exe\""));

        assert!(
            render_trinity_manifests(TrinityRepo::Shulni, &stable_tag, &BTreeMap::new()).is_err()
        );
    }

    #[test]
    fn parse_opts_supports_repo_all_and_optional_tag() {
        let root = Path::new("/tmp/sharbh-test");
        let args_all: Vec<String> = vec!["--repo", "all", "--dry-run"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let opts_all = parse_opts(root, &args_all)
            .unwrap_or_else(|e| panic!("repo all: {e}"))
            .unwrap_or_else(|| panic!("expected Some opts"));
        assert_eq!(opts_all.repos.len(), 7);
        assert!(opts_all.tag.is_none());
        assert!(opts_all.dry_run);

        let args_single: Vec<String> = vec!["--repo", "sharbh"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let opts_single = parse_opts(root, &args_single)
            .unwrap_or_else(|e| panic!("single without tag: {e}"))
            .unwrap_or_else(|| panic!("expected Some opts"));
        assert_eq!(opts_single.repos, vec![TrinityRepo::Sharbh]);
        assert!(opts_single.tag.is_none());

        let args_bad: Vec<String> = vec!["--repo", "all", "--tag", "v0.0.1"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(parse_opts(root, &args_bad).is_err());
    }
}
