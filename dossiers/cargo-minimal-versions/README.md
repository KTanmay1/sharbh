# cargo-minimal-versions

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [taiki-e/cargo-minimal-versions](https://github.com/taiki-e/cargo-minimal-versions)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.85"`) Cargo subcommand automating `-Z minimal-versions` and `-Z direct-minimal-versions` (`toml_edit 0.25`, `lexopt 0.3`, `semver 1`, `ctrlc 3.4.4`, `same-file 1.0.1`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-minimal-versions** (`taiki-e/cargo-minimal-versions`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `taiki-e/cargo-minimal-versions` | SPDX `Apache-2.0` | release `v0.1.40` | stars `82` | pushed `2026-12-19` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo minimal-versions` subcommand wrapping `check`, `test`, and `clippy` with minimal semver resolution. |
| **TUI** | None | Non-interactive terminal output (`termcolor 1`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation lives in `README.md` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `82` stars, `0` forks, `7` open issues, and `1` open PR on `taiki-e/cargo-minimal-versions` (`main` branch, HEAD `442a2bd63d` committed and pushed `2026-12-19`, `#64` bump `ctrlc`).
* **Verified releases:** Latest **`v0.1.40`** (`2026-12-03`), after `v0.1.39` (`2026-11-22`), `v0.1.38` (`2026-11-01`), and `v0.1.37` (`2026-03-20`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Automates `-Z minimal-versions` and `-Z direct-minimal-versions`:** Solves the common trap where `cargo check -Z minimal-versions` fails solely because of dev-dependencies or stale lockfiles.
* **Strips dev-dependencies safely (`toml_edit 0.25`):** Temporarily removes non-essential dev-dependency constraints when resolving lower bounds, then restores `Cargo.toml` cleanly (handling signals via `ctrlc 3.4.4`).
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.85"`):** Aligned intentionally with sibling `cargo-hack` maintenance conventions.
* **Minimalist dependency profile (`lexopt 0.3`, `semver 1`, `same-file 1.0.1`, `anyhow 1.0.47`, `serde_json 1`, `termcolor 1`):** Avoids bloated CLI frameworks (`clap`) for fast installs.
* **Strict repository lint hygiene:** Ships `.clippy.toml` (`pedantic`, `unsafe_op_in_unsafe_fn`, `unreachable_pub`), `.deny.toml`, `.cspell.json`, `.taplo.toml`, `.markdownlint-cli2.yaml`, and `.shellcheckrc`.
* **Explicit `cargo-binstall` metadata:** Sets `disabled-strategies = ["quick-install"]`, favoring direct author GitHub Release tarballs over third-party build farms.
* **Prevents broken downstream semver bounds:** Catches crates declaring `foo = "1.0"` while accidentally relying on APIs introduced in `foo 1.3`.
* **Nightly resolver requirement:** Uses unstable Cargo `-Z` resolver flags under the hood, then can check with stable `rustc` where supported.
* **Single-maintainer quality signal:** Authored by `taiki-e` (`cargo-hack`, `cargo-llvm-cov`), with rapid late-2026 maintenance (`v0.1.38`–`v0.1.40` across 5 weeks).
* **Zero runtime linkage:** Pure CI/library-author verification CLI; never shipped in Sharbh binaries.
* **Why Sharbh uses it as Interop:** Sharbh locks exact versions inside its workspace (`Cargo.lock`); **`cargo-minimal-versions`** serves as an optional CI **`Interop`** check for published library crates.

```mermaid
flowchart LR
    Toml["Cargo.toml + Direct Deps"] --> MV["cargo minimal-versions (v0.1.40)"]
    MV --> Strip["toml_edit 0.25 Temp Strip Dev-Deps"]
    Strip --> Res["cargo -Z (direct-)minimal-versions"]
    Res --> Check["Verify Lower SemVer Bounds"]
    Check --> Restore["ctrlc 3.4.4 Safe Restore"]
    Sharbh["Sharbh / srx-ci (SemVer Bounds Interop)"] --> MV
```

---

## Release Notes and Feature Evolution

* **`v0.1.40` (`2026-12-03`, `main` `442a2bd63d` `2026-12-19`, `82` stars, `Apache-2.0` / `MIT`):** Continued active late-2026 maintenance (`#64` bumped `ctrlc 3.5.3 -> 3.5.4`).
* **Late-2026 release cadence:** Followed `v0.1.39` (`2026-11-22`), `v0.1.38` (`2026-11-01`), and `v0.1.37` (`2026-03-20`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags parsed via `lexopt 0.3` (`--direct`, `--ignore-private`, `--workspace`, `--all-features`), plus standard `Cargo.toml` manifests.
* **Trust scope:** Temporarily modifies `Cargo.toml` during runs (`ctrlc 3.4.4` restores on interrupt); always run on clean Git worktrees or CI runners.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Test published crates in CI:** Run `cargo minimal-versions check --all-features` on clean CI runners to validate lower semver bounds.
2. **Use `--direct` first:** Start with `-Z direct-minimal-versions` to avoid transitive crate noise before enforcing full minimal resolution.
3. **Run in clean worktrees:** Because `toml_edit 0.25` edits manifests temporarily, avoid running alongside concurrent uncommitted edits.
4. **Trust author tarballs over third-party CDNs:** Note `taiki-e` explicitly sets `disabled-strategies = ["quick-install"]` in `Cargo.toml`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `82` stars, `0` forks, `7` open issues, and `1` open PR on `taiki-e/cargo-minimal-versions` (`Apache-2.0` and `MIT`).
* **Resolution latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Rust baseline:** `edition = "2024"`, `rust-version = "1.85"`.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Single-maintainer concentration:** Small bus factor (`82` stars, `0` forks, maintained by `taiki-e`).
* **Hard-kill manifest corruption risk:** A `SIGKILL` during execution bypasses `ctrlc 3.4.4` cleanup, leaving temporarily edited `Cargo.toml` files behind.
* **Unstable Cargo flag coupling:** Depends on nightly `-Z minimal-versions` / `-Z direct-minimal-versions` behavior.

---

## Architectural Trade-offs and Limitations

* **Accurate lower-bound CI vs. nightly resolver dependency:** Solves real semver drift that normal locked builds hide, while requiring nightly Cargo resolution.
* **Minimalist `lexopt`/`toml_edit` design vs. zero-config UX:** Ultra-fast compile and small binary, yet expects developers to understand Cargo manifest restoration semantics.
* **Library-crate value vs. application lockfiles:** Most valuable for reusable crates rather than locked binary workspaces like `srx`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `0` GHSAs, `.deny.toml`. | `82` stars, `0` forks (single maintainer). |
| Clean `lexopt` + `toml_edit`; `edition = "2024"`. | `SIGKILL` leaves edited manifest; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Accurate lower-bound checks for public `srx-*` libs. | Upstream Cargo `-Z` flag changes. |
| Author sets `disabled-strategies = ["quick-install"]`. | Overlap with native Cargo features once stabilized. |

* **Strategic takeaway:** Keep **`cargo-minimal-versions`** as an optional library-CI **`Interop`** check; run strictly on clean ephemeral worktrees.

---

## Competitive Positioning and TCO

| Dimension | cargo-minimal-versions (`v0.1.40`) | cargo-careful (`v0.4.10`) | cargo-public-api (`v0.53.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2021"`) | Rust (6 crates) | Pure Rust |
| Primary role | Minimal semver tester | Checked-`std` native runner | Public API diff checker | Local-first ADE |
| Runtime deps | `7` crates | `5` crates | Workspace crates | N/A |

* **Operational TCO:** `$0` dual-permissive license; saves downstream crate consumers from silent lower-bound compile failures.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Crate maintainer:** Verifies declared minimum dependency versions actually compile before publishing to crates.io.
* **CI engineer:** Automates `--direct` minimal-version checks without maintaining fragile shell `sed` hacks.
* **Supply-chain reviewer:** Notes `disabled-strategies = ["quick-install"]` as a reference pattern for trusting author-built tarballs.
* **Switching costs and lock-in:** Negligible — zero runtime or manifest additions required; churn triggers include stabilization of Cargo's native `-Z minimal-versions` flags or single-maintainer staleness.

---

## STRIDE Threat Model

| Category | Risk in cargo-minimal-versions (`v0.1.40`) | Mitigation in Sharbh (`srx` / Library CI) |
| :--- | :--- | :--- |
| **Spoofing** | Third-party prebuilt binary alters CI check | Follow `disabled-strategies = ["quick-install"]` |
| **Tampering** | `SIGKILL` leaves stripped `Cargo.toml` dirty | Run only in clean ephemeral worktrees |
| **Repudiation** | Unrecorded nightly tag obscures test drift | Pin exact nightly date + `v0.1.40` |
| **Information Disclosure** | None (purely local Cargo wrapper) | Keep CI logs secret-free |
| **Denial of Service** | Transitive older crates pull broken builds | Start with `--direct` minimal checks |
| **Elevation of Privilege** | Older vulnerable deps pulled during test | Never ship minimal-resolved binaries |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SIGKILL` skips `ctrlc` restore | Low | Low | Dirty local `Cargo.toml` | `git status` diff | `git checkout -- Cargo.toml` |
| Old transitive dep fails compile | Low | High | Red CI job | `cargo check` error | Use `--direct` or bump floor |
| Single-maintainer pause | Low | Low | Stale `-Z` compatibility | Commit age check | Fall back to raw nightly `-Z` flags |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor `taiki-e` advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust library maintainers enforcing accurate semver dependency floors on crates.io. |
| **Positioning & Messaging** | Drop-in automation for `-Z minimal-versions` and `-Z direct-minimal-versions`. |
| **Distribution & Acquisition Channels** | Distributed via `taiki-e/cargo-minimal-versions` (`82` stars) and crates.io (`v0.1.40`). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); maintained by `taiki-e`. |
| **Sales Motion & Adoption Loop** | Adopted alongside `cargo-hack` and `taiki-e/install-action` in GitHub Actions workflows. |
| **Ecosystem, Partnerships & Moats** | Consistent `taiki-e` repo lint template (`.deny.toml`, `.clippy.toml`, `lexopt`). |
| **Retention, Expansion & Risks** | Focused niche; future stabilization inside Cargo itself may eventually retire the wrapper. |

### Sharbh Counter-GTM Playbook

* **Keep workspace locked:** Sharbh's app binaries build against locked `Cargo.lock`; run `cargo-minimal-versions` strictly on reusable library crates.
* **Clean worktree guard:** Enforce clean ephemeral checkout before allowing any manifest-rewriting tool to run.
* **Author-signed binaries only:** Respect `disabled-strategies = ["quick-install"]` when pulling security-sensitive CI helpers.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-minimal-versions Effective Today

* Focused dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust `edition = "2024"` tool (`v0.1.40`, `0` GHSAs) from `taiki-e` with tiny `lexopt`/`toml_edit` deps, strict `.deny.toml`/clippy lints, and safe `ctrlc` restoration.

### 2. How Sharbh Outperforms or Uses It

* **Library-CI `Interop`:** Validates lower semver bounds for published pure-Rust crates without touching Sharbh's core runtime.
* **No dirty-tree mutation:** Runs strictly inside clean CI worktrees so unexpected `SIGKILL` events never corrupt local developer manifests.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Single-maintainer bus factor (`0` forks) and nightly `-Z` resolver coupling.
* Temporary in-place `Cargo.toml` mutation instead of virtual/isolated resolution.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [taiki-e/cargo-minimal-versions Repository (Apache-2.0 / MIT)](https://github.com/taiki-e/cargo-minimal-versions)
* [cargo-minimal-versions `v0.1.40` Release Notes](https://github.com/taiki-e/cargo-minimal-versions/releases/tag/v0.1.40)
* [cargo-minimal-versions `Cargo.toml`](https://github.com/taiki-e/cargo-minimal-versions/blob/main/Cargo.toml)

---

## Cross-References

* [cargo-hack Dossier](../cargo-hack/README.md)
* [cargo-quickinstall Dossier](../cargo-quickinstall/README.md)
* [cargo-public-api Dossier](../cargo-public-api/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)