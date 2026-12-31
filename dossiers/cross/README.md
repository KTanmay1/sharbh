# cross

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [cross-rs/cross](https://github.com/cross-rs/cross)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.85.0"`) container-backed cross-compilation and cross-testing wrapper for Cargo (`targets.toml`, `crosstool-ng/`, `docker/`, `xtask`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cross** (`cross-rs/cross`, alias `rust-embedded/cross`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `cross-rs/cross` | SPDX `Apache-2.0` | release `v0.2.5` | stars `8376` | pushed `2026-12-27` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Drop-in `cross` binary proxies Cargo subcommands (`build`, `test`, `check`, `clippy`) into target containers. |
| **TUI** | None | Non-interactive CLI output proxied from Cargo and container engines. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | Targets mobile cross-compilation outputs only; no mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `8,376` stars, `471` forks, `233` open issues, and `31` open PRs on `cross-rs/cross` (`main` branch, HEAD `c6efdb2f20` committed `2026-12-27`; alias `rust-embedded/cross`).
* **Verified releases:** Latest tagged release **`v0.2.5`** (`2023-02-04`), after `v0.2.4` (`2022-07-10`), `v0.2.3` (`2022-07-09`), and `v0.2.2` (`2022-06-25`) — a multi-year crates.io release gap despite active `main` commits through `2026-12-27`.
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `deny.toml`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Containerized target matrix (`targets.toml`, `crosstool-ng/`, `docker/`):** Maps Rust target triples to prebuilt container images containing cross-linkers and QEMU user-mode emulators.
* **Drop-in Cargo proxy (`clap 4.5.45`, `rustc_version 0.4.0`, `semver 1.0.26`):** Mirrors Cargo CLI flags transparently while injecting container mounts, sysroots, and runner variables.
* **SELinux and BSD fixes (`#962`, `#1166`, `v0.2.5`):** Adjusts SELinux volume relabeling across shared containers (`#962`) and adds FreeBSD `memstat` support (`#1166`).
* **Rust 2024 modernization on `main` (`edition = "2024"`, `rust-version = "1.85.0"`):** Upgrades the workspace CLI and `xtask` helper well ahead of the stale `v0.2.5` crates.io release.
* **Structured error reporting (`color-eyre 0.6.5`, `thiserror 2.0`):** Formats actionable diagnostics when Docker, Podman, or target image lookups fail.
* **Config and shell parsing (`toml 0.9`, `serde 1.0.219`, `serde_json 1.0.143`, `shell-escape 0.1.5`, `shell-words 1.1.0`):** Reads `Cross.toml` overrides safely and escapes container command arguments.
* **Platform runtime helpers (`nix 0.30.1`, `libc 0.2.175`, `winapi 0.3.9`, `dunce 1.0.5`, `directories 6.0`):** Handles UID/GID mapping on Unix and canonical Windows volume paths cleanly.
* **Signal and temp isolation (`signal-hook 0.4`, `tempfile =3.24.0`, `which 8.0`, `lto = true`):** Forwards cancellation cleanly, discovers Docker/Podman engines, and builds compact LTO release binaries.
* **Multi-year release gap caveat (`v0.2.5` from `2023-02-04`):** Consumers installing from crates.io miss years of `main` fixes unless pinning explicit Git revisions.
* **Dependency hygiene (`deny.toml`):** Tracks permissive license rules and advisories across the Rust workspace.
* **Why Sharbh uses it as Interop:** Sharbh prefers `cargo-zigbuild` for fast linker-only builds; **`cross`** serves strictly as an optional external **`Interop`** tool for QEMU cross-testing.

```mermaid
flowchart LR
    Crate["Cargo Workspace + Cross.toml"] --> Cross["cross CLI (v0.2.5 / main)"]
    Cross --> Engine["Docker / Podman Engine (SELinux #962)"]
    Engine --> Image["targets.toml Image (crosstool-ng + QEMU)"]
    Image --> Out["Cross-Compiled Binary / Test Result"]
    Sharbh["Sharbh / srx-build (Optional Test Interop)"] --> Cross
```

---

## Release Notes and Feature Evolution

* **`v0.2.5` (`2023-02-04`, `main` `c6efdb2f20` `2026-12-27`, `8,376` stars, `Apache-2.0` / `MIT`):** Fixed SELinux labels across containers/host mounts (`#962`) and included `memstat` in FreeBSD builds (`#1166`).
* **Release gap note:** Previous releases `v0.2.4` (`2022-07-10`), `v0.2.3` (`2022-07-09`), and `v0.2.2` (`2022-06-25`) clustered in 2022; `main` continues receiving commits through late 2026 without a tagged `v0.3.x`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `Cross.toml` (`[build]`, `[target.<triple>]`), `CROSS_CONTAINER_ENGINE`, `CROSS_CONTAINER_OPTS`, `CROSS_REMOTE`, and standard Cargo flags.
* **Trust scope:** Mounts host workspaces, Cargo caches, and Docker/Podman sockets into containers; passing `--privileged` or unpinned custom images grants broad host access.
* **Keybindings:** None; non-interactive CLI wrapper.

---

## Developer Workflow Analysis

1. **Prefer lightweight linker first:** Use `cargo-zigbuild` for routine glibc-pinned Linux cross-compiles without container overhead.
2. **Invoke `cross` for QEMU tests:** Run `cross test --target aarch64-unknown-linux-gnu` inside rootless Podman when native hardware is absent.
3. **Pin image digests:** Override `Cross.toml` images with immutable SHA256 digests instead of mutable tags.
4. **Watch the `v0.2.5` drift:** Track upstream `main` commit SHAs when hitting bugs already fixed after `2023-02-04`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `8,376` stars, `471` forks, `233` open issues, and `31` open PRs on `cross-rs/cross` (`Apache-2.0` and `MIT`).
* **Container startup overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived CLI; container engine RSS excluded).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `cross-rs/cross`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Container socket and mount exposure:** Requires Docker/Podman access plus bind-mounting the host workspace, widening blast radius on untrusted `build.rs` or custom `Cross.toml` images.
* **Stale tagged release cadence:** Nearly four years between `v0.2.5` (`2023-02-04`) and `main` HEAD (`2026-12-27`) leaves crates.io users on outdated code.

---

## Architectural Trade-offs and Limitations

* **Full container + QEMU vs. `zig cc` cross-linking:** Supports running cross-compiled tests and obscure OS targets (`crosstool-ng`), yet demands gigabyte images and a container daemon.
* **Release stability vs. `main` freshness:** Pinning `v0.2.5` yields reproducible installs but omits modern `edition = "2024"` improvements on `main`.
* **Rootless Podman vs. Docker daemon:** Podman reduces host privilege risk yet hits occasional bind-mount and SELinux quirks (`#962`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `8,376` stars, `0` GHSAs. | Stale crates.io release (`v0.2.5` in 2023). |
| QEMU cross-testing, `targets.toml`, Podman/Docker. | Requires container engine, no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Broad embedded and Tier-2/3 Rust target coverage. | Docker socket risk on untrusted `Cross.toml`. |
| Active `main` (`edition = "2024"`, `deny.toml`). | Superseded on fast paths by `cargo-zigbuild`. |

* **Strategic takeaway:** Keep **`cross`** strictly as an optional external **`Interop`** tool for QEMU cross-testing on pinned container digests.

---

## Competitive Positioning and TCO

| Dimension | cross (`v0.2.5` / `main`) | cargo-zigbuild (`v0.25.1`) | maturin (`v1.17.3`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Container cross-build/test | Zig cross-linker wrapper | Rust-to-Python wheels | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; container image storage and daemon maintenance raise CI runner costs vs. `cargo-zigbuild`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Runs `cargo test` for ARM64, musl, and BSD targets in CI without maintaining bare-metal runner fleets.
* **SRE / operator:** Audits reproducible container-based toolchains (`crosstool-ng/`) when shipping static Linux artifacts.
* **Developer:** Cross-compiles embedded or foreign-arch binaries from one `cross build --target` command.
* **Switching costs and lock-in:** Low — `Cross.toml` is a small optional file over standard Cargo targets; migration friction is low, and churn triggers include slow container pulls, Docker-in-Docker restrictions, and stale crates.io releases.

---

## STRIDE Threat Model

| Category | Risk in cross (`v0.2.5` / `main`) | Mitigation in Sharbh (`srx` / Build Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Redirected alias (`rust-embedded/cross`) or mutable tag | Track `cross-rs/cross` and pin image digests |
| **Tampering** | Compromised third-party `Cross.toml` image | Disallow custom images from untrusted PRs |
| **Repudiation** | Unrecorded container digest on release artifact | Log image SHA256 digest in CI provenance |
| **Information Disclosure** | Host env or secrets mounted into container | Strip secrets and avoid ambient host mounts |
| **Denial of Service** | Multi-GB image pulls exhaust runner disk | Prune unused target images; prefer `cargo-zigbuild` |
| **Elevation of Privilege** | Docker socket or `--privileged` container escape | Prefer rootless Podman without privileged flags |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Untrusted `Cross.toml` runs hostile image | High | Low | Host mount / credential exposure | Config policy review | Allowlist approved base digests only |
| Stale `v0.2.5` lacks upstream fix | Medium | Medium | Failing modern Rust cross build | CI build failure | Pin audited `main` commit or `cargo-zigbuild` |
| SELinux relabel error across containers | Low | Medium | Permission denied in mount | Container stderr | Apply `#962` (`v0.2.5+`) / Podman tuning |
| Missing `SECURITY.md` disclosure | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust systems, CLI, and embedded engineers needing zero-setup cross-testing. |
| **Positioning & Messaging** | Zero-setup container cross-compilation and QEMU testing for any Rust target. |
| **Distribution & Acquisition Channels** | Distributed via `cross-rs/cross` (`8,376` stars), crates.io, GHCR images, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained under `cross-rs`. |
| **Sales Motion & Adoption Loop** | Drop-in `cross` command replacing `cargo` makes first-time cross builds effortless. |
| **Ecosystem, Partnerships & Moats** | Deep embedded-Rust heritage (`rust-embedded/cross`), rich `crosstool-ng/` image matrix. |
| **Retention, Expansion & Risks** | High brand awareness, yet stalled crates.io releases push teams toward `cargo-zigbuild`. |

### Sharbh Counter-GTM Playbook

* **Fast path first:** Default routine Linux cross-compiles to `cargo-zigbuild` to avoid container daemon overhead.
* **Rootless digest rule:** Require rootless Podman and pinned image SHA256 digests when invoking `cross` for QEMU tests.
* **Alias hygiene:** Record `rust-embedded/cross` -> `cross-rs/cross` inside `dossiers/sources.md`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cross Effective Today

* Iconic **`Apache-2.0`** and **`MIT`** Rust cross-build wrapper (`8,376` stars, `471` forks, `v0.2.5` tagged, `main` `c6efdb2f20`) updated to Edition 2024 (`rust-version = "1.85.0"`), with `targets.toml`, `crosstool-ng/`, SELinux fix (`#962`), `deny.toml`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Optional QEMU test `Interop`:** Used strictly when foreign-architecture test execution is needed outside native runners.
* **Lighter default lane:** Keeps containerless `cargo-zigbuild` as the primary cross-linker path.
* **Provenance clarity:** Tracks redirect alias `rust-embedded/cross` inside `dossiers/sources.md`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring privileged container daemons and bind mounts for routine cross-compilation.
* Leaving tagged package releases nearly four years behind active `main` commits.
* Missing root `SECURITY.md` disclosure policy in high-reach build tooling.

---

## Primary Sources

* [cross-rs/cross Repository (Apache-2.0 / MIT)](https://github.com/cross-rs/cross)
* [cross `v0.2.5` Release Notes](https://github.com/cross-rs/cross/releases/tag/v0.2.5)

---

## Cross-References

* [cargo-zigbuild Dossier](../cargo-zigbuild/README.md)
* [maturin Dossier](../maturin/README.md)
* [cargo-hack Dossier](../cargo-hack/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
