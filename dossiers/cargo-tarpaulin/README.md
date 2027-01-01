# cargo-tarpaulin

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [xd009642/tarpaulin](https://github.com/xd009642/tarpaulin) ([crates.io](https://crates.io/crates/cargo-tarpaulin))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`) code-coverage tool (`llvm_profparser 0.16`, `gimli 0.34.0`, `object 0.41`, `syn 3.0`, `quick-xml 0.43`, optional `coveralls`/`git2`, Linux `ptrace`/`libc 0.2.184`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-tarpaulin** (`xd009642/tarpaulin`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `xd009642/tarpaulin` | SPDX `Apache-2.0` | release `0.39.0` | stars `3029` | pushed `2026-12-28` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo tarpaulin` subcommand computing line/branch coverage and emitting Cobertura XML, LCOV, HTML, and JSON reports. |
| **TUI** | None | Non-interactive terminal summary output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Generates static HTML coverage reports locally; no hosted console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `3,029` stars, `200` forks, `38` open issues, and `7` open PRs on `xd009642/tarpaulin` (`develop` branch, HEAD `bb35531b36` committed and pushed `2026-12-28`, "Harden workflows for security").
* **Verified releases:** Latest **`0.39.0`** (`2026-12-20`), after `0.38.1` (`2026-12-07`), `0.38.0` (`2026-12-06`), and `0.37.6` (`2026-11-05`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Dual coverage engines (`ptrace` + LLVM `llvm_profparser 0.16`):** Supports both legacy Linux `ptrace` breakpoint tracing and modern LLVM source-based instrumentation (including Wasm via `llvm_profparser/wasm`).
* **Modern Rust baseline (`edition = "2024"`):** Tracks current ecosystem crates (`syn 3.0`, `object 0.41`, `gimli 0.34.0`, `quick-xml 0.43`, `cargo_metadata 0.23`, `cargo-config2 0.1.44`).
* **Active CI security hardening (`bb35531b36`, `2026-12-28`):** Latest `develop` commit explicitly hardened GitHub Actions workflows for security.
* **Multiple report formats (`tarpaulin.toml`):** Emits XML (Cobertura via `quick-xml 0.43`), LCOV, JSON, HTML, and optional Coveralls uploads (`coveralls-api 0.7.1`).
* **Optional heavy TLS/Git features (`coveralls`, `vendored-openssl`):** Default features pull `coveralls-api` and `git2 0.22`; disabling defaults trims native dependencies sharply.
* **Linux-first `ptrace` heritage (`libc 0.2.184`):** Legacy `ptrace` mode targets Linux `x86_64`/`x86`/`aarch64`, while LLVM mode extends reach across OS targets.
* **AST-aware line filtering (`syn 3.0`, `proc-macro2 1.0`):** Excludes dead/unreachable syntax forms and test attributes from coverage denominators accurately.
* **Strong community footprint (`3,029` stars, `200` forks):** One of the oldest and most recognized Rust coverage CLIs, backed by detailed `TROUBLESHOOTING.md` and Slim/Nightly Dockerfiles.
* **Comparison to `cargo-llvm-cov`:** While `cargo-llvm-cov` runs cross-platform natively on LLVM instrumentation with minimal overhead, `cargo-tarpaulin` retains wide CI adoption and Wasm `profparser` support.
* **Zero runtime linkage:** Pure developer/CI coverage CLI; never shipped inside Sharbh binaries.
* **Why Sharbh uses it as Interop:** Sharbh prefers `cargo-llvm-cov` for cross-platform coverage CI; **`cargo-tarpaulin`** serves as an optional Linux/Wasm **`Interop`** alternative.

```mermaid
flowchart LR
    Src["Rust Workspace + Tests"] --> TP["cargo tarpaulin 0.39.0 (tarpaulin.toml)"]
    TP --> Eng["LLVM profparser 0.16 (Wasm) / Linux ptrace"]
    Eng --> Filter["syn 3.0 + gimli 0.34.0 + object 0.41"]
    Filter --> Out["Cobertura XML / LCOV / HTML / JSON"]
    Sharbh["Sharbh / srx-ci (Coverage Interop)"] --> TP
```

---

## Release Notes and Feature Evolution

* **`0.39.0` (`2026-12-20`, `develop` `bb35531b36` `2026-12-28`, `3,029` stars, `Apache-2.0` / `MIT`):** Current release followed on `develop` by workflow security hardening (`bb35531b36`).
* **Rapid late-2026 cadence:** Followed `0.38.1` (`2026-12-07`), `0.38.0` (`2026-12-06`), and `0.37.6` (`2026-11-05`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `tarpaulin.toml`, CLI flags (`--engine llvm`, `--out`, `--skip-clean`, `--no-default-features`), and `TROUBLESHOOTING.md` Docker seccomp notes.
* **Trust scope:** `ptrace` mode requires `SYS_PTRACE` inside Docker runners; prefer `--engine llvm` to avoid relaxing container seccomp profiles.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Disable unused Coveralls defaults:** Build with `--no-default-features --features wasm` when uploading is unnecessary so `git2 0.22` and OpenSSL stay out of CI images.
2. **Use `--engine llvm` over `ptrace`:** Avoid granting `CAP_SYS_PTRACE` inside CI containers and gain cross-platform coverage consistency.
3. **Compare against `cargo-llvm-cov`:** Keep `cargo-llvm-cov` primary in Sharbh CI and run `cargo-tarpaulin` only for legacy Cobertura/Wasm checks.
4. **Track workflow hardening (`bb35531b36`):** Pin `0.39.0+` builds in CI environments.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `3,029` stars, `200` forks, `38` open issues, and `7` open PRs on `xd009642/tarpaulin` (`Apache-2.0` and `MIT`).
* **Coverage wall time & RAM:** `Unmeasured` inside the Sharbh benchmark harness.
* **Release velocity:** `4` tags across 45 days (`0.37.6`–`0.39.0`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **`CAP_SYS_PTRACE` container friction:** Legacy `ptrace` tracing demands elevated Docker capabilities (`--security-opt seccomp=unconfined` in older guides).
* **Default `coveralls` + `git2` bloat:** Pulling `git2 0.22` and optional OpenSSL increases image size and CVE surface unnecessarily for offline coverage runs.
* **Platform quirks:** `ptrace` mode remains Linux-only; users still encounter occasional line-mapping quirks documented in `TROUBLESHOOTING.md`.

---

## Architectural Trade-offs and Limitations

* **Rich built-in report formats vs. heavier dependency graph:** Bundles Cobertura XML, LCOV, HTML, JSON, and Coveralls out of the box at the cost of `git2`/`coveralls-api` defaults.
* **Legacy `ptrace` compatibility vs. modern LLVM speed:** Supporting both engines helps older setups yet increases code complexity relative to `cargo-llvm-cov`.
* **Container capability cost:** `ptrace` requires broader privileges than pure LLVM instrumentation.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `3,029` stars, `0` GHSAs. | Default `coveralls`/`git2` feature bloat. |
| LLVM + Wasm + `ptrace`; workflow hardened (`bb35531b36`). | `ptrace` needs `SYS_PTRACE`; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Wasm `profparser` coverage for `Lane 1` plugins. | Ecosystem shift toward `cargo-llvm-cov`. |
| Cobertura XML compatibility for external CI. | `ptrace` seccomp friction in locked-down runners. |

* **Strategic takeaway:** Keep **`cargo-tarpaulin`** as an optional **`Interop`** coverage tool (LLVM engine, no default `coveralls`); keep `cargo-llvm-cov` primary in Sharbh.

---

## Competitive Positioning and TCO

| Dimension | cargo-tarpaulin (`0.39.0`) | cargo-llvm-cov (ref) | cargo-watch (`v8.5.3`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`CC0-1.0`** (archived) | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | Tracked separately | **`Disqualified`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Coverage (LLVM + `ptrace`) | LLVM coverage CLI | Retired file watcher | Local-first ADE |
| Open issues / PRs | `38` / `7` | N/A | Frozen | N/A |

* **Operational TCO:** `$0` dual-permissive license; integrates seamlessly with Cobertura/LCOV quality gates.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer:** Measures unit-test line coverage locally across workspace crates and Wasm targets.
* **Platform engineer:** Publishes Cobertura XML or LCOV artifacts into CI coverage gates cleanly.
* **SRE / operator:** Enforces `--engine llvm` so CI runners never require `CAP_SYS_PTRACE` or unconfined seccomp.
* **Security engineer:** Disables default `coveralls`/`git2` features to minimize scanner/runner dependency surface.
* **Switching costs and lock-in:** Low — standard LCOV and Cobertura XML outputs match `cargo-llvm-cov`; migration friction is tiny, and churn triggers include `CAP_SYS_PTRACE` restrictions or slower `ptrace` runs.

---

## STRIDE Threat Model

| Category | Risk in cargo-tarpaulin (`0.39.0`) | Mitigation in Sharbh (`srx` / Coverage CI) |
| :--- | :--- | :--- |
| **Spoofing** | External Coveralls token misuse | Disable default `coveralls` feature offline |
| **Tampering** | Compromised CI workflow alters reports | Mirror `bb35531b36` workflow hardening |
| **Repudiation** | Coverage exclusions hide untested code | Review `tarpaulin.toml` diffs explicitly |
| **Information Disclosure** | Coveralls upload leaks private source paths | Emit local LCOV/XML artifacts only |
| **Denial of Service** | `ptrace` slowdown stalls large suites | Select `--engine llvm` in CI |
| **Elevation of Privilege** | `CAP_SYS_PTRACE` / unconfined seccomp | Never grant `SYS_PTRACE` on shared runners |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SYS_PTRACE` denied in hardened runner | Low | High | Failed coverage job | `ptrace` error | Switch to `--engine llvm` |
| Unintended source upload to Coveralls | Medium | Low | Private repo leak | CI secret review | Build with `--no-default-features` |
| `git2` / OpenSSL build failure | Low | Medium | Failed CI install | Cargo compile error | Disable default `coveralls` feature |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Monitor `xd009642/tarpaulin` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust application/library teams tracking CI coverage via Cobertura, LCOV, or Coveralls. |
| **Positioning & Messaging** | Turnkey Rust code-coverage CLI with LLVM, Wasm, and Linux `ptrace` support. |
| **Distribution & Acquisition Channels** | Distributed via `xd009642/tarpaulin` (`3,029` stars), crates.io (`0.39.0`), and Docker images. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Long-time Rust CI default with deep `TROUBLESHOOTING.md` docs and Dockerfiles. |
| **Ecosystem, Partnerships & Moats** | Broad awareness (`3,029` stars) plus native `llvm_profparser` Wasm coverage. |
| **Retention, Expansion & Risks** | Healthy active cadence (`0.39.0`); faces steady competition from leaner `cargo-llvm-cov`. |

### Sharbh Counter-GTM Playbook

* **Least-privilege coverage:** Reject `CAP_SYS_PTRACE` / unconfined seccomp; use LLVM instrumentation exclusively.
* **Strip network defaults:** Keep coverage strictly offline without `coveralls`/`git2` uploads.
* **Lean CI defaults:** Favor `cargo-llvm-cov` cross-platform while keeping `cargo-tarpaulin` documented as Wasm/Cobertura `Interop`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-tarpaulin Effective Today

* Mature dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust `edition = "2024"` coverage tool (`3,029` stars, `0.39.0`, `0` GHSAs) supporting LLVM instrumentation, Wasm (`llvm_profparser 0.16`), Cobertura XML, LCOV, and recent CI workflow hardening (`bb35531b36`).

### 2. How Sharbh Outperforms or Uses It

* **Optional Linux/Wasm `Interop`:** Covers niche Cobertura/Wasm coverage runs with `--engine llvm --no-default-features` outside Sharbh runtime crates.
* **Zero elevated capabilities:** Keeps CI runners locked down without `CAP_SYS_PTRACE`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Default network/Git feature bloat (`coveralls-api`, `git2 0.22`) inside a local coverage CLI.
* Legacy `ptrace` workflows requiring relaxed container seccomp policies.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [xd009642/tarpaulin Repository (Apache-2.0 / MIT)](https://github.com/xd009642/tarpaulin)
* [cargo-tarpaulin `0.39.0` Release Notes](https://github.com/xd009642/tarpaulin/releases/tag/0.39.0)
* [cargo-tarpaulin on crates.io](https://crates.io/crates/cargo-tarpaulin)

---

## Cross-References

* [cargo-llvm-cov Dossier](../cargo-llvm-cov/README.md)
* [cargo-careful Dossier](../cargo-careful/README.md)
* [cargo-msrv Dossier](../cargo-msrv/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)