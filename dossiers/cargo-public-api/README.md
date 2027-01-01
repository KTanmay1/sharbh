# cargo-public-api

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [cargo-public-api/cargo-public-api](https://github.com/cargo-public-api/cargo-public-api) ([crates.io](https://crates.io/crates/cargo-public-api))
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** 6-crate workspace (`rustdoc-json`, `rustup-toolchain`, `public-api`, `cargo-public-api`, `repo-tests`, `scripts/release-helper`, `resolver = "2"`) inspecting and diffing Rust public APIs via `rustdoc` JSON
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-public-api** (`cargo-public-api/cargo-public-api`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `cargo-public-api/cargo-public-api` | SPDX `MIT` | release `v0.53.0` | stars `593` | pushed `2027-01-01` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo public-api` subcommand listing and diffing public crate items across Git refs or crates.io versions. |
| **TUI** | None | Static colored terminal diff output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Published via `crates.io/crates/cargo-public-api` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `593` stars, `43` forks, `2` open issues, and `0` open PRs on `cargo-public-api/cargo-public-api` (`main` branch, HEAD `18e3cc79f0` committed and pushed `2027-01-01`, `#951`).
* **Verified releases:** Latest **`v0.53.0`** (`2026-12-01`), after `v0.52.0` (`2026-05-25`), `v0.51.0` (`2026-02-26`), and `v0.50.2` (`2025-12-19`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **6-crate modular Rust workspace (`resolver = "2"`):** Separates concerns across `rustdoc-json`, `rustup-toolchain`, `public-api`, `cargo-public-api`, `repo-tests`, and `scripts/release-helper`.
* **`rustdoc` JSON extraction (`rustdoc-json`):** Builds structured compiler-authoritative JSON representations of every exported module, struct, enum, trait, function, and impl.
* **Readable human-facing API diffs (`public-api`):** Renders normalized one-line signatures so reviewers spot accidental public exports or breaking signature edits instantly in PRs.
* **Cross-version Git/crates.io diffing:** Runs `cargo public-api diff` against previous commits, branches, tags, or published crates.io releases.
* **Automated toolchain management (`rustup-toolchain`):** Manages nightly `rustdoc` JSON compatibility transparently when stable `rustc` lacks the required format version.
* **Workflow security hardening (`zizmor.yml`, `deny.toml`):** Actively scans GitHub Actions with `zizmor` and Cargo dependencies with `cargo-deny`.
* **Rich isolated test matrix (`test-apis/`):** Excludes standalone fixture crates (`resolver-3`, `comprehensive_api`, `auto_traits`, `comprehensive_api_proc_macro`, `lint_error`, `other-lib-name`, `no-lib`) from root `Cargo.lock` for parallel test isolation.
* **Very low backlog (`2` open issues, `0` open PRs):** Exceptionally clean repository maintenance with automated Dependabot refreshes (`#951`, `2027-01-01`).
* **Complement to `cargo-semver-checks`:** While `cargo-semver-checks` flags rule-based semver violations, `cargo-public-api` displays the exact human-readable API diff surface.
* **Zero runtime footprint:** Strictly a developer/CI API-governance CLI; never linked into Sharbh binaries.
* **Why Sharbh uses it as Interop:** Sharbh locks internal crate traits strictly; **`cargo-public-api`** serves as an optional CI **`Interop`** reviewer alongside `cargo-semver-checks`.

```mermaid
flowchart LR
    Ref["Crate Commit / Tag / crates.io"] --> Doc["rustdoc-json + rustup-toolchain"]
    Doc --> Norm["public-api Normalized Signatures"]
    Norm --> Diff["cargo public-api diff (v0.53.0)"]
    Diff --> Gate["PR Surface Review + SemVer Audit"]
    Sharbh["Sharbh / srx-ci (API Diff Interop)"] --> Diff
```

---

## Release Notes and Feature Evolution

* **`v0.53.0` (`2026-12-01`, `main` `18e3cc79f0` `2027-01-01`, `593` stars, `MIT`):** Current release tracking updated `rustdoc` JSON schemas, with live dependency hygiene (`#951` `2027-01-01`).
* **Steady 2026 cadence:** Followed `v0.52.0` (`2026-05-25`), `v0.51.0` (`2026-02-26`), and `v0.50.2` (`2025-12-19`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`--simplified`, `--omit-blanket-impls`, `--omit-auto-trait-impls`, `--deny`), `rustup` nightly toolchain pinning, and CI GitHub Actions steps.
* **Trust scope:** Executes `rustdoc` against the inspected workspace (same trust level as compiling the crate); pair with `zizmor.yml` and `deny.toml` practices.
* **Keybindings:** Non-interactive CLI output only.

---

## Developer Workflow Analysis

1. **Snapshot PR API surfaces:** Run `cargo public-api diff` on public `srx-*` library crates during PR review to catch accidental `pub` leaks.
2. **Simplify noisy trait impls:** Pass `--omit-blanket-impls` and `--omit-auto-trait-impls` so diffs highlight meaningful API changes.
3. **Pair with `cargo-semver-checks`:** Enforce automated semver failure rules via `cargo-semver-checks` and attach human-readable diffs from `cargo-public-api`.
4. **Track `rustdoc` JSON version compatibility:** Keep `cargo-public-api` updated (`v0.53.0+`) alongside pinned nightly toolchains.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `593` stars, `43` forks, `2` open issues, and `0` open PRs on `cargo-public-api/cargo-public-api` (`MIT`).
* **Diff latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Workspace health:** `6` workspace crates, `0` active GHSAs, `zizmor.yml` + `deny.toml` enabled.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; proactively runs `zizmor.yml` and `deny.toml` in CI; **no root `SECURITY.md`**.
* **Nightly `rustdoc` JSON churn:** Major `rustc` releases regularly bump `rustdoc` JSON format versions, forcing companion `cargo-public-api` upgrades.
* **Noise on blanket/auto traits:** Default full dumps can overwhelm PR reviewers unless `--omit-*` flags are enabled.
* **Missing `Apache-2.0` dual option:** Ships `MIT`-only (still cleanly inside Sharbh's permissive allowlist).

---

## Architectural Trade-offs and Limitations

* **Human-readable exact API diff vs. automated semver linting:** Shows every added/changed signature directly, while leaving formal semver violation scoring to `cargo-semver-checks`.
* **`rustdoc` JSON fidelity vs. nightly coupling:** Uses the real compiler frontend instead of fragile regex parsing, at the cost of nightly format churn.
* **Library-crate focus:** Less relevant for internal binary crates with no exported Rust API.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `0` GHSAs, `2` issues / `0` PRs. | Nightly `rustdoc` JSON format churn. |
| `zizmor.yml` + `deny.toml` + `resolver-3` tests. | No root `SECURITY.md`; noisy full impl dumps. |

| Opportunities | Threats |
| :--- | :--- |
| Crystal-clear PR API diffs for `srx-*` traits. | Unpinned nightly breaks CI diff jobs. |
| Clean complement to `cargo-semver-checks`. | Overlap if `cargo-semver-checks` absorbs diffs. |

* **Strategic takeaway:** Keep **`cargo-public-api`** as an optional PR-review **`Interop`** tool alongside `cargo-semver-checks` for any exported Rust crate.

---

## Competitive Positioning and TCO

| Dimension | cargo-public-api (`v0.53.0`) | cargo-minimal-versions (`v0.1.40`) | trybuild (`1.0.128`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (6 crates) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Public API diff tool | Minimal semver tester | Compile-fail UI harness | Local-first ADE |
| Open issues / PRs | `2` / `0` | `7` / `1` | `27` / `5` | N/A |

* **Operational TCO:** `$0` **`MIT`** license; speeds API review and blocks accidental `pub` exposure before release tags.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer / library maintainer:** Reviews exact public API diffs before cutting minor or major releases.
* **Developer / code reviewer:** Spots accidental trait-bound tightenings or leaked internal types directly inside PR checks.
* **SRE / release manager:** Verifies exported `Foundation` wrapper traits remain stable across Sharbh checkpoints.
* **Switching costs and lock-in:** Negligible — zero runtime or `Cargo.toml` lock-in; migration friction is minimal, and churn triggers include `rustdoc` JSON schema breaks on new nightlies or consolidation onto `cargo-semver-checks`.

---

## STRIDE Threat Model

| Category | Risk in cargo-public-api (`v0.53.0`) | Mitigation in Sharbh (`srx` / PR CI) |
| :--- | :--- | :--- |
| **Spoofing** | Altered baseline ref hides breaking diff | Pin immutable Git SHAs / crates.io tags |
| **Tampering** | Compromised CI workflow edits API baseline | Mirror `zizmor.yml` GitHub Actions checks |
| **Repudiation** | Unrecorded flags hide omitted impl changes | Commit standardized CLI flags in CI config |
| **Information Disclosure** | None (purely local `rustdoc` wrapper) | Keep private crate API diffs internal |
| **Denial of Service** | Massive crate `rustdoc` JSON spikes RAM | Diff changed workspace crates only |
| **Elevation of Privilege** | Runs `build.rs` / proc-macros during `rustdoc` | Run inside standard sandboxed PR CI |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `rustdoc` JSON version mismatch | Low | Medium | Failed CI diff step | `rustdoc-json` error | Pin matching nightly or bump `v0.53.0+` |
| Noisy blanket impl output | Low | Medium | Reviewer misses real break | Diff length | Add `--omit-blanket-impls` |
| Missing `rustup` nightly | Low | Low | Local command fails | Toolchain check | Install pinned nightly in dev docs |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor GitHub advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust library authors, SDK teams, and platform teams policing public API contracts. |
| **Positioning & Messaging** | Compiler-accurate, human-readable public API listings and diffs for Rust crates. |
| **Distribution & Acquisition Channels** | Distributed via `cargo-public-api/cargo-public-api` (`593` stars) and crates.io (`v0.53.0`). |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); community-maintained under dedicated org. |
| **Sales Motion & Adoption Loop** | Lightweight PR comment diffs earn rapid adoption alongside `cargo-semver-checks`. |
| **Ecosystem, Partnerships & Moats** | Reusable `public-api` and `rustdoc-json` library crates with `resolver-3` test coverage. |
| **Retention, Expansion & Risks** | Very healthy repo (`2` issues, `0` PRs); nightly `rustdoc` JSON format coupling requires steady bumps. |

### Sharbh Counter-GTM Playbook

* **Adopt `zizmor.yml` hygiene:** Sharbh's CI borrows `cargo-public-api`'s workflow-security posture (`zizmor` + `deny.toml`).
* **Diff wrapper traits:** Run `cargo public-api diff` on exported `Foundation` trait boundaries to prevent accidental downstream leaks.
* **Keep nightly isolated:** Pin the `rustdoc` JSON nightly strictly inside the optional API-diff job.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-public-api Effective Today

* Clean 6-crate **`MIT`** Rust workspace (`593` stars, `v0.53.0`, `0` GHSAs, `2` open issues, `0` open PRs) with `zizmor.yml`, `deny.toml`, `resolver-3` test coverage, and live `2027-01-01` maintenance.

### 2. How Sharbh Outperforms or Uses It

* **Optional API-review `Interop`:** Surfaces concise, compiler-accurate diffs of exported Sharbh wrapper traits alongside `cargo-semver-checks`.
* **No runtime impact:** Lives strictly inside developer/CI workflows outside Sharbh shipping binaries.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring nightly `rustdoc` JSON toolchains for routine stable PR checks.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [cargo-public-api/cargo-public-api Repository (MIT)](https://github.com/cargo-public-api/cargo-public-api)
* [cargo-public-api `v0.53.0` Release Notes](https://github.com/cargo-public-api/cargo-public-api/releases/tag/v0.53.0)
* [cargo-public-api on crates.io](https://crates.io/crates/cargo-public-api)

---

## Cross-References

* [cargo-semver-checks Dossier](../cargo-semver-checks/README.md)
* [cargo-minimal-versions Dossier](../cargo-minimal-versions/README.md)
* [trybuild Dossier](../trybuild/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)