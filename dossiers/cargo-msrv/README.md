# cargo-msrv

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [foresterre/cargo-msrv](https://github.com/foresterre/cargo-msrv) ([cargo-msrv Book](https://foresterre.github.io/cargo-msrv))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** 9-crate workspace (`cargo-msrv-cli`, `context`, `reporter`, `reporter-human`, `rust-releases`, `rust-tools`, `search`, `types`, `msrv`, `rust-version = "1.97"`) finding and verifying Minimum Supported Rust Versions
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-msrv** (`foresterre/cargo-msrv`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `foresterre/cargo-msrv` | SPDX `Apache-2.0` | release `v0.20.0-beta.7` | stars `1266` | pushed `2026-12-31` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo msrv` (`find`, `verify`, `list`, `set`, `show`) with human, JSON, and minimal reporters. |
| **TUI** | None | Structured terminal progress output (`storyteller`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation book hosted at `foresterre.github.io/cargo-msrv` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,266` stars, `49` forks, `91` open issues, and `12` open PRs on `foresterre/cargo-msrv` (`main` branch, HEAD `26c073841d` committed `2026-12-08`, `#1454`, pushed `2026-12-31`).
* **Verified releases:** Latest **`v0.20.0-beta.7`** (`2026-11-24`), after `v0.20.0-beta.6` (`2026-10-25`), `v0.20.0-beta.5` (`2026-10-22`), and `v0.20.0-beta.4` (`2026-10-21`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **9-crate modular Rust workspace:** Splits responsibilities cleanly across `cargo-msrv-cli`, `cargo-msrv-context`, `cargo-msrv-reporter`, `cargo-msrv-reporter-human`, `cargo-msrv-rust-releases`, `cargo-msrv-rust-tools`, `cargo-msrv-search`, `cargo-msrv-types`, and `msrv`.
* **Binary-search MSRV discovery (`cargo-msrv-search`):** Uses `rustup` toolchains to bisect historical Rust releases until finding the lowest compiler passing `check` or `test`.
* **Multiple release-index backends:** Enables `rust-releases-changelog-source`, `rust-releases-dist-source`, and `rust-releases-github-source` by default for resilient offline/online release lookup.
* **Structured multi-format reporting (`storyteller`, `tracing-subscriber` JSON):** Emits human-readable and machine-parseable CI output (`#1454` fixed `TestResult::add_failure`).
* **Safe manifest editing (`toml_edit`, `camino`):** Updates `package.rust-version` automatically via `cargo msrv set` while preserving formatting and comments.
* **Strong supply-chain repo hygiene (`deny.toml`, `about.toml`, `about.hbs`, `codecov.yml`):** Ships dependency policy checks, third-party license templates, and full `book/` + `design/` docs.
* **Build metadata embedding (`vergen 10.0.2`, `vergen-gitcl 10.0.2`):** Records exact Cargo and `rustc` build provenance in the CLI binary.
* **High own MSRV (`rust-version = "1.97"`):** Requires recent stable Rust to compile the tool itself, though it checks arbitrarily older MSRVs.
* **Containerized distribution (`Dockerfile`):** Supports isolated CI runner execution without altering developer `rustup` state.
* **Zero runtime linkage:** Pure CI/release-engineering CLI; never linked into Sharbh workspace crates.
* **Why Sharbh uses it as Interop:** Sharbh maintains a rolling `1.92.0+` MSRV policy inside `AGENTS.md`; **`cargo-msrv`** serves as an optional CI **`Interop`** verifier for workspace crates.

```mermaid
flowchart LR
    WS["Cargo.toml (rust-version)"] --> CM["cargo msrv find / verify (v0.20.0-beta.7)"]
    CM --> Idx["rust-releases (changelog / dist / github)"]
    Idx --> Bis["cargo-msrv-search Binary Search (rustup)"]
    Bis --> Rep["storyteller Human / JSON Report"]
    Sharbh["Sharbh / srx-ci (MSRV Interop)"] --> CM
```

---

## Release Notes and Feature Evolution

* **`v0.20.0-beta.7` (`2026-11-24`, `main` `26c073841d` `2026-12-08`, pushed `2026-12-31`, `1,266` stars, `Apache-2.0` / `MIT`):** Active `0.20` beta cycle with `#1454` fixing `TestResult::add_failure`.
* **Rapid late-2026 beta cadence:** Followed `v0.20.0-beta.6` (`2026-10-25`), `v0.20.0-beta.5` (`2026-10-22`), and `v0.20.0-beta.4` (`2026-10-21`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `package.rust-version`, `package.metadata.msrv`, CLI flags (`--min`, `--max`, `--include-all-patch-releases`, `--bisect`), and `dirs 7.0.0` cache folders.
* **Trust scope:** Downloads and executes official `rustup` toolchains and invokes crate `build.rs` scripts during verification.
* **Keybindings:** Non-interactive CLI output only.

---

## Developer Workflow Analysis

1. **Verify declared `1.92.0+` floor:** Run `cargo msrv verify` in CI against Sharbh's `Cargo.toml` MSRV so accidental newer-API calls fail early.
2. **Use `find` sparingly in CI:** Prefer `verify` on PRs and schedule binary-search `find` sweeps nightly to conserve disk and bandwidth.
3. **Prune downloaded toolchains:** Clean older `rustup` toolchains on disk-bounded CI runners (`dirs 7.0.0` cache).
4. **Pin stable release vs. `0.20` beta:** Track `v0.20.0-beta.7` carefully for JSON reporter stability inside automation.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,266` stars, `49` forks, `91` open issues, and `12` open PRs on `foresterre/cargo-msrv` (`Apache-2.0` and `MIT`).
* **Bisect wall time & disk usage:** `Unmeasured` inside the Sharbh benchmark harness (depends heavily on `rustup` download caching).
* **Workspace scale:** `9` modular Rust crates with `deny.toml` and `about.toml`.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; ships `deny.toml` and `about.toml`; **no root `SECURITY.md`**.
* **Multi-toolchain disk pressure:** Bisecting Rust releases installs several full `rustup` toolchains, risking disk exhaustion on tight runners.
* **Pre-release `beta` churn:** `v0.20.0-beta.4` through `beta.7` show ongoing refactoring ahead of `0.20.0` GA.
* **High `91` open issues:** Mostly edge cases across workspace members, custom `rustup` mirrors, and Windows/target cross-checks.

---

## Architectural Trade-offs and Limitations

* **Automated binary-search MSRV vs. disk/network cost:** Eliminates guessing `rust-version`, yet pulls gigabytes of `rustup` toolchains if uncached.
* **9-crate modularity vs. heavy build (`rust-version = "1.97"`):** Clean separation of reporter/search/index crates comes with a high MSRV to build the tool itself.
* **Local `rustup` mutation:** Installs toolchains into the active `RUSTUP_HOME` unless isolated in containers.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `1,266` stars, `0` GHSAs. | High disk usage from `rustup` bisect toolchains. |
| `deny.toml`, `about.toml`, JSON output, 9 crates. | `v0.20.0-beta.7` churn; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Automates Sharbh's rolling `1.92.0+` MSRV gate. | Disk-bounded CI failures during full `find`. |
| Reusable `msrv` / `rust-releases` crates. | Native Cargo MSRV-aware resolver adoption. |

* **Strategic takeaway:** Keep **`cargo-msrv`** strictly as an optional CI **`Interop`** verifier (`verify` mode on PRs, pruned `rustup` caches); never bundle it inside Sharbh binaries.

---

## Competitive Positioning and TCO

| Dimension | cargo-msrv (`v0.20.0-beta.7`) | cargo-geiger (`0.14.0`) | cargo-xwin (`v0.25.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (9 crates, `1.97`) | Rust (`edition = "2018"`, `1.97`) | Rust (`edition = "2024"`, `1.89`) | Pure Rust |
| Primary role | MSRV finder & verifier | `unsafe` usage counter | Windows MSVC cross-builder | Local-first ADE |
| Open issues / PRs | `91` / `12` | `50` / `8` | `0` / `0` | N/A |

* **Operational TCO:** `$0` dual-permissive license; eliminates manual matrix edits when checking minimum Rust version promises.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Enforces workspace `rust-version` promises automatically across PR CI checks.
* **Developer:** Runs `cargo msrv find` occasionally after dependency upgrades to discover new minimum compiler floors.
* **SRE / operator:** Tracks `rustup` cache disk quotas inside containerized MSRV verification jobs.
* **Security engineer:** Reviews `deny.toml` and `about.toml` hygiene before adding external CI tooling.
* **Switching costs and lock-in:** Low — standard `Cargo.toml` `rust-version` field requires zero vendor lock-in; migration friction is tiny, and churn triggers include disk bloat or Cargo's built-in MSRV-aware resolver.

---

## STRIDE Threat Model

| Category | Risk in cargo-msrv (`v0.20.0-beta.7`) | Mitigation in Sharbh (`srx` / MSRV CI) |
| :--- | :--- | :--- |
| **Spoofing** | Altered release index returns wrong compiler | Verify official `rustup` HTTPS signatures |
| **Tampering** | Untrusted `build.rs` runs during old `rustc` check | Execute only on reviewed PRs in CI |
| **Repudiation** | Unrecorded flags hide skipped feature combos | Commit exact `--all-features` flags in CI |
| **Information Disclosure** | None (purely local/CI toolchain runner) | Keep private crate names off public logs |
| **Denial of Service** | Repeated `rustup` downloads exhaust disk | Run `verify` only in PR CI; prune cache |
| **Elevation of Privilege** | Runs arbitrary workspace test binaries | Isolate inside ephemeral CI containers |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `rustup` downloads fill CI disk | Medium | High | Failed runner / canceled job | Disk quota monitor | Run `verify` only; prune toolchains |
| Beta API/JSON output shift | Low | Medium | Broken CI parser step | JSON parse error | Pin exact release tag |
| Stale release index blocks `find` | Low | Low | Failed search command | HTTP / parse error | Switch release-index source |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track `foresterre` advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust library maintainers, workspace owners, and distro packagers honoring MSRV contracts. |
| **Positioning & Messaging** | Automated binary search and CI verification for Minimum Supported Rust Version (`rust-version`). |
| **Distribution & Acquisition Channels** | Distributed via `foresterre/cargo-msrv` (`1,266` stars), crates.io, and `foresterre.github.io/cargo-msrv`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Adopted directly alongside `cargo-hack` and `cargo-minimal-versions` in GitHub Actions. |
| **Ecosystem, Partnerships & Moats** | Deep `rust-releases` abstraction, `book/` docs, and strong `deny.toml` hygiene. |
| **Retention, Expansion & Risks** | Durable niche (`1,266` stars); Cargo's native MSRV resolver complements rather than fully replaces `verify`. |

### Sharbh Counter-GTM Playbook

* **`verify` over `find`:** Run `cargo msrv verify` against Sharbh's declared `1.92.0+` floor to stay fast and disk-bounded.
* **Prune `RUSTUP_HOME`:** Clean ephemeral toolchains immediately after scheduled `find` sweeps.
* **Adopt `about.toml` discipline:** Mirror `cargo-msrv`'s license-template automation across Sharbh releases.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-msrv Effective Today

* Mature 9-crate dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust workspace (`1,266` stars, `v0.20.0-beta.7`, `0` GHSAs) with `deny.toml`, `about.toml`, `book/` docs, `toml_edit` manifest updates, and resilient multi-source release indexes.

### 2. How Sharbh Outperforms or Uses It

* **CI MSRV `Interop`:** Audits Sharbh's rolling `1.92.0+` compatibility promise without adding runtime dependencies to `srxd`.
* **Disk-bounded runner discipline:** Restricts PR CI to single-toolchain `verify` checks rather than unbounded `find` downloads.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Unbounded `rustup` toolchain accumulation inside persistent developer/CI caches.
* Missing root `SECURITY.md` disclosure file and long `0.20.0-beta.x` cycles.

---

## Primary Sources

* [foresterre/cargo-msrv Repository (Apache-2.0 / MIT)](https://github.com/foresterre/cargo-msrv)
* [cargo-msrv Official Book](https://foresterre.github.io/cargo-msrv)
* [cargo-msrv `v0.20.0-beta.7` Release Notes](https://github.com/foresterre/cargo-msrv/releases/tag/v0.20.0-beta.7)

---

## Cross-References

* [cargo-minimal-versions Dossier](../cargo-minimal-versions/README.md)
* [cargo-geiger Dossier](../cargo-geiger/README.md)
* [cargo-hack Dossier](../cargo-hack/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)