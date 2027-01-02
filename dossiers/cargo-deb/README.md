# cargo-deb

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [kornelski/cargo-deb](https://github.com/kornelski/cargo-deb) | [lib.rs/cargo-deb](https://lib.rs/cargo-deb)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2024"`, MSRV `1.85`) Debian `.deb` packager (`cargo_deb` library + `cargo-deb` CLI, `clap 4.6.6`, `[package.metadata.deb]`, `autoscripts/`, `systemd.md`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-deb** (`kornelski/cargo-deb`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `kornelski/cargo-deb` | SPDX `MIT` | release `v3.8.0` | stars `586` | pushed `2026-09-01` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo deb` (`src/main.rs`) building Debian/Ubuntu `.deb` packages directly from `Cargo.toml`. |
| **TUI** | None | Non-interactive CLI and library crate (`cargo_deb`) only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Crate page hosted on lib.rs / docs.rs only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `586` stars, `68` forks, and `21` open issues on `kornelski/cargo-deb` (`main` branch, pushed `2026-09-01`).
* **Verified releases:** Latest **`v3.8.0`** (`2026-09-01`), after **`v3.7.0`** (`2026-05-02`), **`v3.6.4`** (`2026-04-28`), **`v3.6.3`** (`2026-02-04`), and **`v3.6.2`** (`2025-10-13`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present.

---

## Core Concepts and Technical Mechanisms

* **Direct Cargo-to-`.deb` packaging:** Reads `[package.metadata.deb]` inside `Cargo.toml` and builds valid Debian/Ubuntu archives without hand-writing `debian/` boilerplate.
* **Dual library and binary crate:** Exports `cargo_deb` (`src/lib.rs`) alongside the `cargo-deb` CLI binary (`src/main.rs`), though `#197` tracks making more API members public.
* **Automatic shared-library resolution:** Setting `depends = "$auto"` inspects linked native dependencies and populates the Debian `Depends:` control field automatically.
* **Declarative asset mapping:** Maps compiled binaries, configs, licenses, and docs via `assets` tuples or structs (`source`, `dest`, `mode`).
* **Systemd and autoscript hooks:** Ships `autoscripts/` and `systemd.md` to generate Debian maintainer scripts for service installation and restart.
* **Dedicated build profile support:** Supports `profile = "dist"` inside `[package.metadata.deb]` for stripped release builds separate from dev profiles.
* **License file embedding:** Bundles package license text automatically using `license-file = ["LICENSE", "5"]` and `copyright` metadata fields.
* **Modern Rust baseline:** Targets `edition = "2024"` and `rust-version = "1.85"` with `clap 4.6.6` (`Cargo.toml` notes open `#205` MSRV friction inside `src/config.rs`).
* **Open packaging ergonomics issues:** Tracks `#202` (bypass/downgrade DEBHELPER autoscript errors) and `#194` (publishing plain binary tarballs alongside `.deb`).
* **Why Sharbh uses it as Interop:** Sharbh coordinates pure-Rust packaging inside `cargo xtask`; **`cargo-deb`** serves as an optional **`Interop`** Debian/Ubuntu Linux packager.

```mermaid
flowchart LR
    Toml["Cargo.toml ([package.metadata.deb])"] --> Deb["cargo-deb v3.8.0 (edition 2024)"]
    Bin["Compiled Binary (profile = dist)"] --> Deb
    Auto["autoscripts/ + systemd.md"] --> Deb
    Deb --> Out["Signed .deb Archive (Debian / Ubuntu)"]
    Sharbh["Sharbh / cargo xtask (Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v3.8.0` (`2026-09-01`, `MIT`):** Latest minor release after `v3.7.0` (`2026-05-02`) and `v3.6.4` (`2026-04-28`).
* **Consistent annual cadence:** Shipped `v3.6.2` (`2025-10-13`), `v3.6.3` (`2026-02-04`), `v3.6.4` (`2026-04-28`), `v3.7.0` (`2026-05-02`), and `v3.8.0` (`2026-09-01`).
* **MSRV drift report:** Open issue `#205` (`2026-06-06`) flags code in `src/config.rs` unstable on declared `rust-version = "1.85"`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Metadata table:** `[package.metadata.deb]` fields include `maintainer`, `copyright`, `license-file`, `extended-description`, `depends`, `section`, `priority`, `assets`, and `profile`.
* **Trust scope:** Executes host packaging tools and generates Debian maintainer scripts (`autoscripts/`); always review generated `postinst`/`prerm` scripts before signing.
* **Keybindings:** Non-interactive CLI and library only.

---

## Developer Workflow Analysis

1. **Declare package metadata:** Add `[package.metadata.deb]` with `assets`, `license-file`, `depends = "$auto"`, and `profile = "dist"`.
2. **Build `.deb` archive:** Run `cargo deb` inside a clean release worktree targeting Debian or Ubuntu architectures.
3. **Inspect archive contents:** Verify file modes, `Depends:` resolution, and `autoscripts/` hooks before signing.
4. **Publish via signed release:** Sign resulting `.deb` artifacts and checksums for APT repositories or GitHub Releases.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `586` stars, `68` forks, and `21` open issues on `kornelski/cargo-deb` (`MIT`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Packaging latency & archive ratio:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **MSRV mismatch (`#205`, open `2026-06-06`):** `src/config.rs` used syntax/APIs unstable on declared Rust `1.85`.
* **Maintainer script risk:** Generated Debian `autoscripts/` execute as `root` during package install/upgrade; misconfiguration carries host-level blast radius.
* **Private library API (`#197`, open `2026-01-20`):** Limits direct programmatic reuse inside external Rust release tools like `cargo xtask`.

---

## Architectural Trade-offs and Limitations

* **Debian-only focus:** Produces `.deb` packages only; RPM, macOS, and Windows installers require sibling tools.
* **Host `depends = "$auto"` coupling:** Automatic shared-library detection depends on matching target sysroot libraries during cross-builds.
* **Missing root `SECURITY.md`:** Relies on standard GitHub issue tracking for packaging reports.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `edition = "2024"`, active (`v3.8.0`). | Debian/Ubuntu `.deb` format only. |
| Zero `debian/` boilerplate; `$auto` deps. | MSRV `1.85` break (`#205`); limited lib API (`#197`). |

| Opportunities | Threats |
| :--- | :--- |
| Clean Linux release path for `srx` / `srxd`. | Unified packagers cover `.deb` + `.rpm` + `.msi`. |
| Systemd unit packaging documented cleanly. | Root-privileged `autoscripts/` magnify mistakes. |

* **Strategic takeaway:** Keep **`cargo-deb`** as an optional **`Interop`** Linux packager for Debian/Ubuntu releases while signing and auditing every emitted `.deb` artifact inside `cargo xtask`.

---

## Competitive Positioning and TCO

| Dimension | cargo-deb (`v3.8.0`) | cargo-workspaces (`v0.4.2`) | cargo-xwin (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust | Rust | Pure Rust |
| Primary role | Debian `.deb` packager | Workspace release CLI | Windows cross-build | Local-first ADE |
| Published GHSAs | `0` | Refer to dossier | Refer to dossier | N/A |

* **Operational TCO:** `$0` permissive license; minimal ongoing maintenance (`21` open issues) for teams shipping `.deb` packages.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Ships reproducible Debian/Ubuntu `.deb` packages directly from Cargo workspaces.
* **Security engineer:** Audits `license-file` inclusion, file permissions (`mode`), and generated root-level `autoscripts/`.
* **SRE / operator:** Deploys `srxd` systemd services cleanly via APT repositories and verified `.deb` checksums.
* **Developer:** Avoids learning complex `dpkg-buildpackage` and `debian/rules` scripts.
* **Switching costs and lock-in:** Low — metadata lives inside standard `[package.metadata.deb]` tables; churn triggers include cross-platform packaging needs or MSRV drift (`#205`).

---

## STRIDE Threat Model

| Category | Risk in cargo-deb (`v3.8.0`) | Mitigation in Sharbh (`srx` Release) |
| :--- | :--- | :--- |
| **Spoofing** | Unsigned `.deb` replaced in transit | Sign `.deb` + SHA-256 receipts with SSH/Sigstore |
| **Tampering** | Wrong file `mode` (`0777`) in `assets` | Assert exact `0755`/`0644` modes post-build |
| **Repudiation** | Missing SBOM/build provenance link | Pair `.deb` with `cargo-cyclonedx` output |
| **Information Disclosure** | Secret file accidentally matched in `assets` | Allowlist explicit binary/doc paths only |
| **Denial of Service** | Broken `autoscripts/` halts package install | Test `.deb` install/purge in clean container |
| **Elevation of Privilege** | Unsafe `postinst` runs as root | Keep daemon unprivileged; minimize scripts |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| MSRV `1.85` compile error (`#205`) | Low | Medium | Tool build failure | CI toolchain pin | Run newer stable Rust to package |
| Cross-arch `$auto` dep mismatch | Medium | Medium | Broken APT install | Clean Docker test | Pin explicit `depends` on cross-builds |
| Buggy `autoscripts/` fails upgrade (`#202`) | High | Low | Broken service state | Upgrade matrix test | Fix maintainer script; issue patch `.deb` |
| Missing `SECURITY.md` delays report | Low | Low | Slower upstream triage | Repo check | Monitor `kornelski/cargo-deb` releases |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust CLI/daemon maintainers targeting Debian and Ubuntu Linux distributions. |
| **Positioning & Messaging** | Zero-boilerplate Cargo subcommand generating native `.deb` packages directly from `Cargo.toml`. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `kornelski/cargo-deb` (`586` stars, `68` forks), and `lib.rs`. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); maintained by Kornel Lesiński and contributors. |
| **Sales Motion & Adoption Loop** | Drop-in CI step replacing fragile shell `fpm` or manual `dpkg` scripts. |
| **Ecosystem, Partnerships & Moats** | Deep `Cargo.toml` convention recognition and systemd packaging docs. |
| **Retention, Expansion & Risks** | Solid `.deb` niche loyalty; multi-format packagers compete on cross-OS breadth. |

### Sharbh Counter-GTM Playbook

* **Hermetic release pipeline:** Invoke `cargo-deb` as an optional **`Interop`** step inside `cargo xtask` with post-build mode and script inspection.
* **Cross-check generated `.deb`:** Pair with `cargo-cyclonedx` SBOMs and clean-container install/purge verification.
* **Strict unprivileged daemon:** Ship minimal systemd units with least-privilege defaults.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-deb Effective Today

* Focused **`MIT`** `edition = "2024"` Cargo packager (`586` stars, `v3.8.0`, `0` GHSAs) delivering `$auto` shared-library detection, `assets` mapping, and `systemd.md` guidance.

### 2. How Sharbh Outperforms or Uses It

* **Optional Linux `Interop`:** Builds Debian/Ubuntu `.deb` packages without adding custom packaging frameworks to Sharbh's runtime.
* **Signed release wrapper:** Wraps emitted `.deb` archives with attestation receipts, mode audits, and container install tests.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Single-format (`.deb` only) limitation without RPM/macOS/Windows output.
* Unverified `autoscripts/` executing with root privileges during APT installs.
* MSRV drift between declared `rust-version` and `src/config.rs` (`#205`).

---

## Primary Sources

* [kornelski/cargo-deb Repository (MIT)](https://github.com/kornelski/cargo-deb)
* [cargo-deb `v3.8.0` Release Notes](https://github.com/kornelski/cargo-deb/releases/tag/v3.8.0)
* [Issue `#205`: `src/config.rs` unstable code on Rust 1.85](https://github.com/kornelski/cargo-deb/issues/205)
* [Issue `#197`: Make `.deb` creation API members public](https://github.com/kornelski/cargo-deb/issues/197)

---

## Cross-References

* [cargo-cyclonedx Dossier](../cargo-cyclonedx/README.md)
* [cargo-workspaces Dossier](../cargo-workspaces/README.md)
* [cargo-xwin Dossier](../cargo-xwin/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
