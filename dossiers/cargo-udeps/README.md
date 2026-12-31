# cargo-udeps

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [est31/cargo-udeps](https://github.com/est31/cargo-udeps)
* **Access & License:** Open-source permissive, **`Apache-2.0`** and **`MIT`** (`LICENSE` verified directly: licensed under MIT or Apache License 2.0 at your option; GitHub API reports `NOASSERTION` due to combined license file)
* **Language / Stack:** **Rust** (`edition = "2024"`) Cargo subcommand embedding `cargo 0.99.0` for compiler-accurate unused dependency detection
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-udeps** (`est31/cargo-udeps`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `est31/cargo-udeps` | SPDX `Apache-2.0` | release `v0.1.61` | stars `2160` | pushed `2026-10-22` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `cargo +nightly udeps` subcommand scans unused `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]`. |
| **TUI** | None | Non-interactive terminal output with optional JSON report. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,160` stars, `56` forks, `46` open issues, and `9` open PRs on `est31/cargo-udeps` (`master` branch, HEAD `354ce235b6` committed and pushed `2026-10-22`).
* **Verified releases:** Latest **`v0.1.61`** (`2026-04-29`), after `v0.1.60` (`2025-11-06`), `v0.1.59` (`2025-09-22`), and `v0.1.57` (`2025-07-06`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `.pre-commit-hooks.yaml`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **License verification nuance (`NOASSERTION` -> `Apache-2.0` and `MIT`):** GitHub SPDX detection reports `NOASSERTION` because both license texts live in one root `LICENSE` file; direct inspection confirms dual **`Apache-2.0`** and **`MIT`** permission.
* **Compiler-accurate detection (`cargo 0.99.0`, `cargo-util 0.2.11`):** Intercepts nightly `rustc` metadata (`-Z save-analysis` / `rmeta` checks) to distinguish genuinely unused crates from macro/re-export tricks missed by grep scanners.
* **Rust 2024 edition (`edition = "2024"`):** Tracks modern Rust syntax and embeds current `cargo 0.99.0` library APIs directly.
* **Optional vendored C libraries (`vendored-openssl`, `vendored-libgit2`):** Supports self-contained builds when system OpenSSL or `libgit2` headers are absent.
* **Structured output (`serde 1.0`, `serde_json 1.0`, `--output json`):** Emits machine-readable unused-dependency reports for CI triage automation.
* **Compact release binary settings (`lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`):** Trims the size of the heavy embedded-Cargo binary.
* **CLI and formatting helpers (`clap 4.0`, `nu-ansi-term 0.50.0`, `cargo-util-terminal 0.1.2`, `anyhow 1.0`):** Provides clean Cargo-style flags and colorized terminal diagnostics.
* **Pre-commit integration (`.pre-commit-hooks.yaml`):** Ships hook definitions for external CI/local cleanup sweeps.
* **Nightly compiler trade-off vs. `cargo-machete`:** Much lower false-positive rate than ripgrep-based `cargo-machete`, yet demands compiling the workspace under nightly `rustc` and rebuilding `cargo 0.99.0`.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `est31/cargo-udeps`.
* **Why Sharbh uses it as Interop:** **`cargo-udeps`** stays strictly an optional external periodic hygiene **`Interop`** tool; fast CI relies on zero-compile `cargo-machete` or native `rustc` lints.

```mermaid
flowchart LR
    Ws["Cargo Workspace (Cargo.toml / Cargo.lock)"] --> Nightly["cargo +nightly udeps (v0.1.61)"]
    Nightly --> CargoLib["Embedded cargo 0.99.0 + rmeta Check"]
    CargoLib --> Filter["Unused Dependency Diff (--output json)"]
    Filter --> Cleanup["Manual Cargo.toml Pruning"]
    Sharbh["Sharbh / srx-verify (Periodic Hygiene Interop)"] --> Nightly
```

---

## Release Notes and Feature Evolution

* **`v0.1.61` (`2026-04-29`, `master` `354ce235b6` `2026-10-22`, `2,160` stars, `Apache-2.0` / `MIT`):** Latest release tracking modern `cargo 0.99.0` on Rust Edition 2024.
* **Steady semiannual cadence:** Followed `v0.1.60` (`2025-11-06`), `v0.1.59` (`2025-09-22`), and `v0.1.57` (`2025-07-06`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `[package.metadata.cargo-udeps.ignore]` inside `Cargo.toml`, CLI flags (`--all-targets`, `--all-features`, `--workspace`, `--output json`, `--backend`), and `.pre-commit-hooks.yaml`.
* **Trust scope:** Executes full workspace compilation (`build.rs`, proc-macros) using nightly `rustc` and links `cargo 0.99.0` (with optional OpenSSL/`libgit2`).
* **Keybindings:** None; non-interactive CLI subcommand.

---

## Developer Workflow Analysis

1. **Use fast check daily:** Run zero-compile `cargo-machete` on fast PR lanes first.
2. **Run `cargo-udeps` periodically:** Execute `cargo +nightly udeps --all-targets --workspace` during scheduled cleanup sweeps.
3. **Allowlist intentional side-effect deps:** Document feature-enabling or proc-macro deps inside `[package.metadata.cargo-udeps.ignore]`.
4. **Never add to workspace deps:** Install as an external binary rather than embedding `cargo 0.99.0`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,160` stars, `56` forks, `46` open issues, and `9` open PRs on `est31/cargo-udeps` (`Apache-2.0` and `MIT`).
* **Scan wall time:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived CLI binary).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `est31/cargo-udeps`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Nightly toolchain & build cost:** Requires nightly `rustc` and compiling the entire workspace plus heavy `cargo 0.99.0` crate on source installs.
* **GitHub SPDX `NOASSERTION` quirk:** Combined root `LICENSE` trips automated license scanners expecting separate `LICENSE-APACHE`/`LICENSE-MIT` files.

---

## Architectural Trade-offs and Limitations

* **Compiler-accurate analysis vs. `cargo-machete` speed:** Virtually eliminates regex false positives, at orders-of-magnitude higher compile time and nightly coupling.
* **Embedded `cargo 0.99.0` vs. CLI wrapping:** Enables deep dependency-graph inspection, yet drags OpenSSL/`libgit2` optional build complexity.
* **Periodic sweep vs. PR merge gate:** Too slow and nightly-dependent for mandatory stable `1.92.0+` merge checks.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `2,160` stars, `0` GHSAs. | Requires nightly `rustc` + heavy `cargo 0.99`. |
| Compiler-accurate unused dep detection. | `NOASSERTION` API quirk; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Trims bloated `Cargo.lock` attack surface. | Nightly churn breaks older `cargo-udeps` pins. |
| Pairs well with zero-compile `cargo-machete`. | Native `rustc` unused-extern-crate lints grow. |

* **Strategic takeaway:** Keep **`cargo-udeps`** strictly as a periodic nightly **`Interop`** audit tool complementing fast read-only **`cargo-machete`**.

---

## Competitive Positioning and TCO

| Dimension | cargo-udeps (`v0.1.61`) | cargo-machete (`v0.10.1`) | cargo-edit (`v0.13.14`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Compiler-accurate unused deps | Zero-compile unused deps | `upgrade`/`set-version` CLI | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; trims compile time and supply-chain surface by pruning dead crates.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Removes dead transitive dependencies from large monorepos accurately without deleting macro-only crates.
* **SRE / operator:** Shrinks SBOM and CVE triage noise by cutting unused packages out of `Cargo.lock`.
* **Developer:** Audits unused `[dev-dependencies]` and `[build-dependencies]` cleanly via `--all-targets --output json`.
* **Switching costs and lock-in:** Low — only an optional ignore table in `Cargo.toml`; migration friction stays negligible, and churn triggers include nightly breakage or zero-compile speed from `cargo-machete`.

---

## STRIDE Threat Model

| Category | Risk in cargo-udeps (`v0.1.61`) | Mitigation in Sharbh (`srx` / Hygiene Lane) |
| :--- | :--- | :--- |
| **Spoofing** | False `NOASSERTION` scanner mismatch | Record verified root `LICENSE` (`Apache-2.0` / `MIT`) |
| **Tampering** | Wrongly deleted dep breaks optional feature | Test with `cargo-hack --each-feature` after prune |
| **Repudiation** | Unrecorded nightly compiler version | Log `rustc +nightly --version` with JSON report |
| **Information Disclosure** | Ambient env read by `build.rs` during scan | Run inside secret-free CI sandbox |
| **Denial of Service** | Heavy `cargo 0.99` compile spikes runner time | Install prebuilt binary; run on scheduled sweeps |
| **Elevation of Privilege** | Untrusted PR triggers `build.rs` / proc-macros | Never run `cargo-udeps` on unreviewed branches |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Nightly `rustc` breaks `v0.1.61` | Low | Medium | Failed hygiene sweep | Exit status stderr | Update `cargo-udeps` or pin nightly |
| False positive on feature-gated crate | Medium | Low | Broken `--no-default-features` build | `cargo-hack` CI check | Restore dep and add `ignore` entry |
| Slow build from embedded `cargo 0.99` | Low | High | Long CI step | Timing log | Use prebuilt release binary |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust workspace maintainers trimming `Cargo.toml` bloat and build latency. |
| **Positioning & Messaging** | Compiler-backed unused dependency detector for Cargo workspaces. |
| **Distribution & Acquisition Channels** | Distributed via `est31/cargo-udeps` (`2,160` stars), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Staple recommendation in Rust build-speed guides and cleanup sprints. |
| **Ecosystem, Partnerships & Moats** | Deep `cargo` crate integration gives higher accuracy than lexical scanners. |
| **Retention, Expansion & Risks** | Steady utility; faces pressure from zero-compile `cargo-machete` and future Cargo built-ins. |

### Sharbh Counter-GTM Playbook

* **Tiered hygiene lane:** Run zero-compile `cargo-machete` on fast checks and nightly `cargo-udeps` periodically.
* **Verify deletions:** Re-run `cargo-hack --each-feature` after pruning any reported crate.
* **Stable CI wall:** Keep nightly-only `cargo-udeps` strictly outside Sharbh's stable `1.92.0+` release gates.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-udeps Effective Today

* Trusted **`Apache-2.0`** and **`MIT`** Rust dependency auditor (`2,160` stars, `56` forks, `v0.1.61`) on Edition 2024 embedding `cargo 0.99.0`, offering compiler-accurate detection across all targets, JSON output, `.pre-commit-hooks.yaml`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Periodic hygiene `Interop`:** Catches genuinely dead crates in deep workspaces with far fewer false positives than regex scanners.
* **License-truth verification:** Confirms dual **`Apache-2.0`** and **`MIT`** text directly from root `LICENSE` despite GitHub's `NOASSERTION` metadata.
* **Zero runtime cost:** Keeps `cargo 0.99.0` and optional `vendored-openssl`/`vendored-libgit2` completely outside Sharbh's build graph.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Coupling stable CI merge gates to nightly `rustc` metadata internals.
* Embedding full `cargo` / `libgit2` / OpenSSL dependency trees inside routine developer helpers.
* Missing root `SECURITY.md` disclosure file in widely installed Cargo plugins.

---

## Primary Sources

* [est31/cargo-udeps Repository (Apache-2.0 / MIT)](https://github.com/est31/cargo-udeps)
* [cargo-udeps `v0.1.61` Release Notes](https://github.com/est31/cargo-udeps/releases/tag/v0.1.61)

---

## Cross-References

* [cargo-machete Dossier](../cargo-machete/README.md)
* [cargo-edit Dossier](../cargo-edit/README.md)
* [cargo-hack Dossier](../cargo-hack/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
