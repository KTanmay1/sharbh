# cargo-edit

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [killercup/cargo-edit](https://github.com/killercup/cargo-edit)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.97"`) Cargo manifest subcommands (`cargo-upgrade`, `cargo-set-version`, optional `cargo-add`/`cargo-rm`, `tame-index 0.27.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-edit** (`killercup/cargo-edit`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `killercup/cargo-edit` | SPDX `Apache-2.0` | release `v0.13.14` | stars `3486` | pushed `2026-10-21` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo-upgrade`, `cargo-set-version`, and feature-gated `cargo-add`/`cargo-rm` (now built into Cargo). |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `3,486` stars, `171` forks, `74` open issues, and `5` open PRs on `killercup/cargo-edit` (`master` branch, HEAD `5cf6c0ba4c` committed and pushed `2026-10-21`).
* **Verified releases:** Latest **`v0.13.14`** (`2026-10-21`, dep updates, bumps MSRV to `1.97`), after `v0.13.13` (`2026-07-15`), `v0.13.12` (`2026-07-14`), and `v0.13.11` (`2026-05-28`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `AI_POLICY.md` and `release.toml`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Multi-binary manifest toolkit (`cargo-upgrade`, `cargo-set-version`, optional `cargo-add`/`cargo-rm`):** Extends Cargo with safe SemVer-incompatible dependency upgrades and workspace version edits while deferring `add`/`rm` to built-in Cargo.
* **Fast crates.io index access (`tame-index 0.27.0`):** Queries sparse HTTP/local crates.io indexes efficiently without embedding heavyweight `git2`/`libgit2` stacks.
* **Workspace metadata discovery (`cargo_metadata 0.23.1`):** Resolves workspace members and inherited dependency tables accurately across multi-crate repositories.
* **Verbosity guidance (`v0.13.13`, `2026-07-15`):** Points single-`--verbose` users to `--verbose --verbose` when additional dependency upgrades remain hidden.
* **Package validation fix (`v0.13.12`, `2026-07-14`):** Errors explicitly on invalid `-p` package names during `cargo set-version` runs.
* **MSRV `1.97` baseline (`edition = "2024"`, `rust-version = "1.97"`, `v0.13.14`):** Tracks very recent stable Rust releases, sitting above Sharbh's rolling `1.92.0+` floor.
* **Minimal utility crates (`serde 1.0.229`, `concolor-control 0.0.7`, `dunce 1.0`, `home 0.5.12`, `anyhow 1.0`):** Keeps manifest editing lightweight and cross-platform cleanly.
* **AI contribution policy (`AI_POLICY.md`):** Documents explicit contributor standards for AI-assisted PRs matching `crate-ci` norms.
* **Release automation config (`release.toml`, `pre-release-replacements`):** Coordinates `CHANGELOG.md` updates using `cargo-release`.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `killercup/cargo-edit`.
* **Why Sharbh uses it as Interop:** Sharbh edits its own workspace version strictly through **`cargo xtask version sync`**; **`cargo-edit`** serves strictly as an optional external **`Interop`** upgrade helper.

```mermaid
flowchart LR
    Index["crates.io Sparse Index (tame-index 0.27.0)"] --> Edit["cargo-upgrade / cargo-set-version (v0.13.14)"]
    Meta["cargo_metadata 0.23.1"] --> Edit
    Edit --> Toml["Updated Cargo.toml Manifests"]
    Toml --> Gate["cargo check + cargo-deny + cargo-hack"]
    Sharbh["Sharbh / srx-xtask (Optional Upgrade Interop)"] --> Edit
```

---

## Release Notes and Feature Evolution

* **`v0.13.14` (`2026-10-21`, `master` `5cf6c0ba4c`, `3,486` stars, `Apache-2.0` / `MIT`):** Updated dependencies and bumped MSRV to `1.97`.
* **Active 2026 cadence:** Followed `v0.13.13` (`2026-07-15`, `--verbose --verbose` hint), `v0.13.12` (`2026-07-14`, `set-version -p` error), and `v0.13.11` (`2026-05-28`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`--incompatible`, `--dry-run`, `--pinned`, `--workspace`, `--exclude`, `--recursive`, `--verbose`) and `[package.metadata.release]` in `Cargo.toml`.
* **Trust scope:** Modifies `Cargo.toml` manifests in place and fetches crate metadata from `crates.io` (or configured registries) via `tame-index 0.27.0`.
* **Keybindings:** None; non-interactive Cargo subcommand.

---

## Developer Workflow Analysis

1. **Preview upgrades first:** Run `cargo upgrade --dry-run --incompatible` before modifying workspace manifests.
2. **Audit license & advisories after:** Re-run `cargo-deny` and `cargo-hack` after any major dependency bump.
3. **Do not override Sharbh `VERSION`:** Keep Sharbh crate versions controlled exclusively by `cargo xtask version sync` (not `cargo set-version`).
4. **Watch MSRV `1.97`:** Use prebuilt binaries or Rust `1.97+` runners when installing `v0.13.14+` from source.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `3,486` stars, `171` forks, `74` open issues, and `5` open PRs on `killercup/cargo-edit` (`Apache-2.0` and `MIT`).
* **Upgrade scan latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Cargo CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `killercup/cargo-edit`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Unintended major bumps:** Running `cargo upgrade --incompatible` blindly can pull breaking APIs or disallowed licenses unless gated by `cargo-deny`.
* **High MSRV (`1.97`):** Prevents building `v0.13.14` from source inside `1.92.0+` environments.

---

## Architectural Trade-offs and Limitations

* **Sparse `tame-index` vs. full Cargo resolver:** Fast and lightweight for manifest version edits, yet defers full lockfile resolution and feature compatibility checks to Cargo.
* **Historical `add`/`rm` absorption:** Native Cargo absorbed `cargo add` and `cargo rm`, narrowing `cargo-edit` primarily to `upgrade` and `set-version`.
* **High MSRV (`1.97`):** Keeps internals clean on modern Rust while restricting older CI images.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `3,486` stars, `0` GHSAs. | `rust-version = "1.97"` exceeds `1.92.0+`. |
| Fast `tame-index 0.27.0`, `--dry-run`, `AI_POLICY.md`. | `add`/`rm` redundant; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Streamlines bulk workspace dependency bumps. | Blind upgrades introduce breaking/bad deps. |
| Active `crate-ci`-style maintenance (`5` PRs). | Cargo may eventually absorb `upgrade` too. |

* **Strategic takeaway:** Keep **`cargo-edit`** strictly as an optional external **`Interop`** dependency-upgrade helper; never replace `cargo xtask version sync` inside Sharbh.

---

## Competitive Positioning and TCO

| Dimension | cargo-edit (`v0.13.14`) | cargo-release (`v1.1.7`) | cargo-udeps (`v0.1.61`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | `upgrade` / `set-version` | Local release orchestrator | Compiler unused-dep audit | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; speeds up routine Rust workspace dependency maintenance.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Runs batch `--dry-run` dependency-upgrade audits across 40+ workspace crates cleanly.
* **SRE / operator:** Tracks available major bumps before scheduling planned security-refresh waves.
* **Developer:** Updates single-crate version floors quickly via `cargo upgrade -p <crate>`.
* **Switching costs and lock-in:** Zero — edits standard `Cargo.toml` manifests with zero checked-in config; migration friction is zero, and churn triggers include MSRV `1.97` constraints or native Cargo absorbing `upgrade`.

---

## STRIDE Threat Model

| Category | Risk in cargo-edit (`v0.13.14`) | Mitigation in Sharbh (`srx` / Hygiene Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Redirected or poisoned registry index URL | Pin official crates.io sparse index over TLS |
| **Tampering** | Blind upgrade pulls incompatible/copyleft dep | Require `cargo-deny` + diff review post-upgrade |
| **Repudiation** | Version changed outside `VERSION` source | Enforce `cargo xtask version check` in hooks |
| **Information Disclosure** | Ambient registry token leaked on query | Run public index queries without private tokens |
| **Denial of Service** | Massive index refresh stalls CI job | Run upgrades manually/scheduled, not per-PR |
| **Elevation of Privilege** | Upgraded crate introduces malicious `build.rs` | Review diff and run `cargo-vet`/CI sandbox |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--incompatible` pulls copyleft crate | High | Low | License gate violation | `cargo-deny` check | Revert `Cargo.toml`/`Cargo.lock` |
| `set-version` drifts from `VERSION` | Medium | Medium | Broken release alignment | `cargo xtask version check` | Run `cargo xtask version sync` |
| MSRV `1.97` source install failure | Low | Medium | Dev/CI install fails | `rustc --version` check | Install prebuilt binary or use `1.97+` |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust crate and monorepo maintainers managing evolving `Cargo.toml` dependencies. |
| **Positioning & Messaging** | Essential Cargo manifest extension (`cargo upgrade`, `cargo set-version`) complementing native Cargo. |
| **Distribution & Acquisition Channels** | Distributed via `killercup/cargo-edit` (`3,486` stars), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained (`crate-ci` lineage). |
| **Sales Motion & Adoption Loop** | Historic home of `cargo add`/`cargo rm` preserves huge ecosystem familiarity. |
| **Ecosystem, Partnerships & Moats** | Clean `tame-index 0.27.0` speed, `--dry-run` ergonomics, and `AI_POLICY.md`. |
| **Retention, Expansion & Risks** | Steady utility; gradual absorption of features into native Cargo shrinks scope over time. |

### Sharbh Counter-GTM Playbook

* **Canonical `VERSION` rule:** Sharbh keeps crate versions synced via `cargo xtask version sync`, never ad-hoc `cargo set-version`.
* **License-gated upgrades:** Follow every `cargo upgrade` with `cargo-deny`, `cargo-audit`, and full test gates.
* **MSRV isolation:** Keep `rust-version = "1.97"` outside Sharbh's `1.92.0+` workspace graph.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-edit Effective Today

* Proven **`Apache-2.0`** and **`MIT`** Cargo utility (`3,486` stars, `171` forks, `v0.13.14`) on Edition 2024 (`rust-version = "1.97"`), powered by `tame-index 0.27.0`, `cargo_metadata 0.23.1`, `--verbose --verbose` hints (`v0.13.13`), `-p` checks (`v0.13.12`), `AI_POLICY.md`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Optional upgrade `Interop`:** Assists maintainers with `--dry-run` dependency-bump previews without touching Sharbh's runtime or `VERSION` flow.
* **Automated post-bump safety:** Combines manifest upgrades with `cargo-deny` and `cargo-hack` verification.
* **Zero MSRV creep:** Isolates `1.97` strictly to external CLI installation.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Raising workspace MSRV (`1.97`) above rolling `1.92.0+` floors for auxiliary CLI tools.
* Running unreviewed major dependency upgrades without license and feature-matrix checks.
* Missing root `SECURITY.md` disclosure policy in manifest-mutating Cargo plugins.

---

## Primary Sources

* [killercup/cargo-edit Repository (Apache-2.0 / MIT)](https://github.com/killercup/cargo-edit)
* [cargo-edit `v0.13.14` Release Notes](https://github.com/killercup/cargo-edit/releases/tag/v0.13.14)

---

## Cross-References

* [cargo-udeps Dossier](../cargo-udeps/README.md)
* [cargo-release Dossier](../cargo-release/README.md)
* [cargo-deny Dossier](../cargo-deny/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
