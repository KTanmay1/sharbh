# cargo-bisect-rustc

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [rust-lang/cargo-bisect-rustc](https://github.com/rust-lang/cargo-bisect-rustc) ([cargo-bisect-rustc Guide](https://rust-lang.github.io/cargo-bisect-rustc/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`) compiler regression bisector (`git2 0.21.0`, `reqwest 0.13.2`, `clap 4.6`, `flate2 1.1.0`, `xz2 0.1.7`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-bisect-rustc** (`rust-lang/cargo-bisect-rustc`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `rust-lang/cargo-bisect-rustc` | SPDX `Apache-2.0` | release `v0.6.12` | stars `208` | pushed `2026-12-28` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `cargo bisect-rustc` subcommand binary-searches nightly and CI `rustc` builds via `rustup`. |
| **TUI** | None | Non-interactive progress bar (`pbr 1.1.1`) and `dialoguer 0.12.0` prompts only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Guide docs only (`rust-lang.github.io/cargo-bisect-rustc/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `208` stars, `65` forks, `46` open issues, and `9` open PRs on `rust-lang/cargo-bisect-rustc` (`main` branch, HEAD `1a5ecd7a6b` committed `2026-12-14`, pushed `2026-12-28`).
* **Verified releases:** Latest **`v0.6.12`** (`2026-10-07`), after `v0.6.11` (`2025-11-10`), `v0.6.10` (`2025-05-27`, `--pretend-to-be-stable` `#335`), and `v0.6.9` (`2024-06-18`, `--term-old`/`--term-new` `#330`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories; ships `TUTORIAL.md`, `MAINTAINING.md`, and `guide/`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Automated compiler bisection:** Binary-searches nightly release dates and individual CI `rustc` merge commits to pinpoint the exact PR introducing an ICE, miscompile, or lint regression.
* **Stable simulation mode (`--pretend-to-be-stable`, `#335`, `v0.6.10`):** Sets `RUSTC_BOOTSTRAP=-1` style checks so nightly toolchains behave like stable compilers during bisection.
* **Custom label flags (`--term-old`, `--term-new`, `#330`, `v0.6.9`):** Adapts search prompts cleanly for progression ("fixes") vs. regression ("breaks") hunting.
* **Git and artifact fetching (`git2 0.21.0`, `reqwest 0.13.2`, `flate2 1.1.0`, `xz2 0.1.7`, `tar 0.4`):** Clones/queries Rust history via `libgit2` (`https`, `ssh`) and extracts compressed CI compiler tarballs locally.
* **Rust 2024 baseline (`edition = "2024"`):** Keeps upstream tooling aligned with current stable Rust syntax.
* **Structured errors and CLI (`thiserror 2`, `anyhow 1`, `clap 4.6`, `dialoguer 0.12.0`):** Guides maintainers cleanly through start/end date bounds and custom test predicates.
* **Test suite discipline (`trycmd 1.2.0`, `quickcheck 1` dev-deps):** Combines snapshot CLI testing with property-based checks on bisection math.
* **Toolchain cleanup & disk note:** Downloads multiple gigabytes of `rustc` artifacts into `rustup` unless `--preserve` is left off or `--preserve-target` is pruned afterward.
* **Official `rust-lang` stewardship:** Ships `TUTORIAL.md`, `MAINTAINING.md`, and `guide/` under the Rust project organization.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `rust-lang/cargo-bisect-rustc`.
* **Why Sharbh uses it as Interop:** **`cargo-bisect-rustc`** serves strictly as an optional external maintainer debugging **`Interop`** tool when rolling MSRV upgrades hit compiler regressions.

```mermaid
flowchart LR
    Bounds["--start / --end Nightly Dates"] --> Bisect["cargo-bisect-rustc (v0.6.12)"]
    Bisect --> Fetch["git2 + reqwest CI Toolchains (xz2/tar)"]
    Fetch --> Test["Minimal Reproducer Predicate"]
    Test --> Commit["Exact Regressing rustc PR"]
    Sharbh["Sharbh Maintainer (Compiler Debug Interop)"] --> Bisect
```

---

## Release Notes and Feature Evolution

* **`v0.6.12` (`2026-10-07`, `main` `1a5ecd7a6b` `2026-12-14`, `208` stars, `Apache-2.0` / `MIT`):** Latest maintenance release on Rust Edition 2024.
* **Measured annual cadence:** Followed `v0.6.11` (`2025-11-10`), `v0.6.10` (`2025-05-27`, `--pretend-to-be-stable` `#335`), and `v0.6.9` (`2024-06-18`, `--term-old`/`--term-new` `#330`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`--start`, `--end`, `--by-commit`, `--regress`, `--pretend-to-be-stable`, `--term-old`, `--term-new`, `--script`, `--preserve`, `--component`).
* **Trust scope:** Downloads and executes historical compiler toolchains and user-supplied `--script` predicates; never run against untrusted repositories on developer hosts.
* **Keybindings:** Optional `dialoguer 0.12.0` prompts only; otherwise non-interactive CLI.

---

## Developer Workflow Analysis

1. **Minimize reproducer first:** Reduce any `rustc` ICE or regression into a tiny standalone crate before bisecting.
2. **Pass `--pretend-to-be-stable`:** Isolate stable-only lint or feature regressions cleanly (`#335`).
3. **Watch local disk space:** Avoid `--preserve` on tight disks and prune downloaded toolchains afterward.
4. **Report upstream cleanly:** Attach the exact regressing PR SHA directly to `rust-lang/rust` issues.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `208` stars, `65` forks, `46` open issues, and `9` open PRs on `rust-lang/cargo-bisect-rustc` (`Apache-2.0` and `MIT`).
* **Bisection wall time:** `Unmeasured` inside the Sharbh benchmark harness (network- and reproducer-bound).
* **Idle RSS:** `Unmeasured` (short-lived CLI binary).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active advisories reported on `rust-lang/cargo-bisect-rustc`.
* **Missing root `SECURITY.md`:** Relies on `rust-lang` org policy rather than a root `SECURITY.md` file.
* **Heavy C dependency (`git2 0.21.0`):** Pulls `libgit2` (`https`, `ssh`) rather than pure-Rust `gix`, keeping it outside Sharbh's workspace graph.
* **Disk exhaustion risk:** Downloading 10–20 historical `rustc` toolchains plus `rust-src`/`clippy` components can quickly eat tens of gigabytes on constrained disks.

---

## Architectural Trade-offs and Limitations

* **Automated CI-commit bisection vs. manual rustup loops:** Saves hours hunting compiler regressions, at high network and disk cost per run.
* **`git2` (`https`/`ssh`) vs. `gix`:** Mature upstream choice for `rust-lang` tooling, yet adds C build dependencies.
* **Maintainer-only tool vs. CI gate:** Intended strictly for interactive bug triage, never routine PR CI gates.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `rust-lang` official, `0` GHSAs. | High disk/bandwidth toolchain downloads. |
| `--pretend-to-be-stable` (`#335`), `--by-commit`. | Links C `git2 0.21.0`; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Pinpoints rolling `1.92+` -> `1.100+` breaks fast. | Exhausts constrained CI/laptop disks quickly. |
| Helps file actionable `rust-lang/rust` bugs. | Old CI artifacts eventually expire upstream. |

* **Strategic takeaway:** Keep **`cargo-bisect-rustc`** strictly as an optional external maintainer debugging **`Interop`** tool for compiler regressions.

---

## Competitive Positioning and TCO

| Dimension | cargo-bisect-rustc (`v0.6.12`) | cargo-hack (`v0.6.48`) | cargo-expand (`1.0.132`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | `rustc` regression bisector | Feature/MSRV matrix tool | Macro expansion viewer | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; temporary disk/bandwidth spikes during active compiler-bug triage.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Pinpoints exact `rustc` commits causing ICEs or silent breaks during rolling compiler upgrades.
* **SRE / operator:** Confirms whether a build regression comes from toolchain updates vs. repository commits.
* **Developer:** Automates tedious nightly `rustup` install/test loops into one command.
* **Switching costs and lock-in:** Zero — stateless troubleshooting tool with no repo config files; migration friction is zero, and churn triggers are limited to disk constraints or expired CI artifacts.

---

## STRIDE Threat Model

| Category | Risk in cargo-bisect-rustc (`v0.6.12`) | Mitigation in Sharbh (`srx` / Debug Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Tampered downloaded compiler tarball | Download strictly from official Rust TLS endpoints |
| **Tampering** | Untrusted `--script` alters host files | Run bisection inside isolated throwaway dirs |
| **Repudiation** | Unrecorded reproducer environment | Attach exact CLI command and PR SHA to reports |
| **Information Disclosure** | Ambient tokens visible to bisected `build.rs` | Run inside secret-free shell environment |
| **Denial of Service** | Cached toolchains fill local disk | Delete downloaded toolchains post-bisect |
| **Elevation of Privilege** | Running untrusted repo under `bisect-rustc` | Bisect minimized trusted reproducers only |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Toolchain cache exhausts disk | Medium | High | Stalled developer machine | Disk usage alert | Remove `bisector-*` `rustup` toolchains |
| Expired CI artifact stops `--by-commit` | Low | Medium | Coarse date-only result | HTTP 404 stderr | Bisect nearest nightly date range |
| Flaky reproducer breaks binary search | Low | Medium | Wrong suspect commit | Manual re-test | Use deterministic minimized crate |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor `rust-lang` security advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust compiler contributors, library maintainers, and workspace upgrade owners. |
| **Positioning & Messaging** | Official `rust-lang` tool to binary-search `rustc` regressions automatically. |
| **Distribution & Acquisition Channels** | Distributed via `rust-lang/cargo-bisect-rustc` (`208` stars), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); backed by Rust team contributors. |
| **Sales Motion & Adoption Loop** | Directly linked from Rust ICE templates and compiler bug triage docs. |
| **Ecosystem, Partnerships & Moats** | Exclusive integration with Rust CI artifact buckets and `rustup` toolchain naming. |
| **Retention, Expansion & Risks** | Essential niche tool for compiler bugs; rarely used outside regression investigations. |

### Sharbh Counter-GTM Playbook

* **Zero runtime dependency:** Keep `git2 0.21.0` and bisection tooling completely outside Sharbh's workspace.
* **Disk-safe execution:** Always prune `rustup` bisector toolchains immediately after finding a regression.
* **Companion to `cargo-hack`:** `cargo-hack --version-range` verifies MSRV floors; `cargo-bisect-rustc` diagnoses why a compiler broke.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-bisect-rustc Effective Today

* Official **`Apache-2.0`** and **`MIT`** Rust regression bisector (`208` stars, `65` forks, `v0.6.12`) on Edition 2024, offering `--pretend-to-be-stable` (`#335`), `--term-old`/`--term-new` (`#330`), `--by-commit` CI binary search, `trycmd` tests, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **External triage `Interop`:** Isolates rare `rustc` regressions during rolling `1.92.0+` -> `1.100.x` baseline bumps without adding workspace deps.
* **Disk hygiene policy:** Prunes cached toolchains after every bisect session.
* **Pure-Rust core preserved:** Keeps `git2 0.21.0` strictly outside Sharbh's build graph.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Consuming gigabytes of local disk silently without automated toolchain cleanup.
* Pulling C-linked `git2` into pure-Rust automation tools where `gix` or HTTPS suffices.
* Missing root `SECURITY.md` disclosure file in official toolchain CLIs.

---

## Primary Sources

* [rust-lang/cargo-bisect-rustc Repository (Apache-2.0 / MIT)](https://github.com/rust-lang/cargo-bisect-rustc)
* [cargo-bisect-rustc `v0.6.12` Release Notes](https://github.com/rust-lang/cargo-bisect-rustc/releases/tag/v0.6.12)
* [cargo-bisect-rustc Guide](https://rust-lang.github.io/cargo-bisect-rustc/)

---

## Cross-References

* [cargo-hack Dossier](../cargo-hack/README.md)
* [cargo-llvm-lines Dossier](../cargo-llvm-lines/README.md)
* [cargo-expand Dossier](../cargo-expand/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
