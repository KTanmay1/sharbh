# cargo-supply-chain

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [rust-secure-code/cargo-supply-chain](https://github.com/rust-secure-code/cargo-supply-chain)
* **Access & License:** Open-source permissive, triple **`Apache-2.0`** (`LICENSE-APACHE`), **`MIT`** (`LICENSE-MIT`), and **`Zlib`** (`LICENSE-ZLIB`)
* **Language / Stack:** **Rust** (`edition = "2018"`) Cargo subcommand auditing crates.io publishers (`cargo_metadata 0.23.0`, `ureq 2.0.1`, `tar 0.4.30`, `flate2`, `csv 1.1`, `dirs 6.0.0`, `bpaf 0.9.1`, `serde_json`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-supply-chain** (`rust-secure-code/cargo-supply-chain`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `rust-secure-code/cargo-supply-chain` | SPDX `Apache-2.0` | release `v0.3.9` | stars `359` | pushed `2026-12-28` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo supply-chain` with `publishers`, `crates`, `json`, and `update` subcommands. |
| **TUI** | None | Non-interactive CLI with `indicatif` progress bars only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `359` stars, `20` forks, and `9` open issues on `rust-secure-code/cargo-supply-chain` (`master` branch, pushed `2026-12-28`).
* **Verified releases (tags & `CHANGELOG.md`):** Latest **`v0.3.9`** (`2026-12-28`), after **`v0.3.8`** (`2026-10-15`), **`v0.3.7`** (`2026-02-05`), **`v0.3.6`** (`2026-01-22`), and **`v0.3.5`** (`2025-09-18`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-01`):** Maintained by the Rust Secure Code working group; no root `SECURITY.md` file present.

---

## Core Concepts and Technical Mechanisms

* **Dependency-graph resolution:** Resolves active workspace packages and resolved versions through `cargo_metadata 0.23.0` before mapping crates.io ownership.
* **CLI subcommands (`bpaf 0.9.1`):** Exposes `publishers`, `crates`, `json`, and `update` with `indicatif 0.17.0` progress bars and structured `serde_json` output.
* **Daily DB dump ingestion (`update`):** Downloads the crates.io daily tarball using `tar 0.4.30`, `flate2`, and `csv 1.1` to avoid live API rate limits.
* **Cross-platform cache discovery:** Uses `dirs 6.0.0` (replacing `xdg` in `v0.3.5`) and writes temp files into a dedicated subdirectory after the `v0.3.9` fix.
* **Live HTTP fallback:** Queries the crates.io API via `ureq 2.0.1` (`tls`, `native-certs`, `json`) when no cached daily dump is present.
* **Schema-resilient CSV parsing (`v0.3.8`):** Adapted when crates.io removed the `gh_login` column from its user CSV dump while preserving compatibility with older caches.
* **Optional transitive dep fix (`v0.3.6`):** Stopped reporting disabled optional transitive dependencies as active supply-chain surface.
* **Open offline and caching gaps:** Tracks `#97` (missing `--offline` flag), `#48` (cache live results), `#78` (transparent dump download), and `#66` (optional dep flags).
* **Triple permissive licensing:** Ships root `LICENSE-APACHE`, `LICENSE-MIT`, and `LICENSE-ZLIB` (`Apache-2.0`, `MIT`, and `Zlib`).
* **Why Sharbh uses it as Interop:** Sharbh runs pure-Rust security gates with `cargo audit` and `cargo deny`. **`cargo-supply-chain`** serves as an optional **`Interop`** human-risk audit showing publisher concentration across transitive crates.io dependencies.

```mermaid
flowchart LR
    Lock["Cargo.lock / Workspace"] --> Meta["cargo_metadata 0.23.0"]
    Dump["crates.io Daily Dump (tar/csv)"] --> Cache["OS Cache Dir (dirs 6.0.0)"]
    Live["crates.io API (ureq 2.0.1)"] --> Join["Publisher Graph Join"]
    Meta --> Join
    Cache --> Join
    Join --> Out["publishers / crates / json"]
```

---

## Release Notes and Feature Evolution

* **`v0.3.9` (`2026-12-28`, `Apache-2.0` / `MIT` / `Zlib`):** Fixed temporary data written directly to the cache directory instead of a subdirectory (regression from `v0.3.5`).
* **`v0.3.8` (`2026-10-15`):** Fixed `cargo supply-chain update` after crates.io removed `gh_login` from its user CSV dump.
* **`v0.3.6` (`2026-01-22`) & `v0.3.5` (`2025-09-18`):** Stopped reporting disabled optional transitive deps, upgraded to `cargo_metadata 0.23`, and migrated cache discovery from `xdg` to `dirs`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Subcommands:** `publishers`, `crates`, `json`, and `update` (plus feature and target flags controlling `cargo_metadata` graph selection).
* **Trust scope:** Read-only auditor of crates.io metadata; connects over HTTPS (`ureq` with `native-certs`) unless using a fresh local dump cache.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Refresh local dump:** Run `cargo supply-chain update` to download the latest daily crates.io CSV snapshot.
2. **Audit publisher concentration:** Execute `cargo supply-chain publishers` to identify accounts with wide publish authority across the graph.
3. **Export machine-readable JSON:** Run `cargo supply-chain json` to feed publisher deltas into periodic supply-chain reviews.
4. **Combine with `cargo-vet` / `cargo-geiger`:** Pair human publisher data with code-review exemptions and unsafe counts.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `359` stars, `20` forks, and `9` open issues on `rust-secure-code/cargo-supply-chain`.
* **Advisory history:** `0` published GHSAs verified `2027-01-01`.
* **Dump download & query latency:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-01`.
* **Missing `--offline` flag (`#97`, open `2024-04-13`):** Users lack an explicit offline-only mode that guarantees zero network requests during air-gapped audits.
* **Uncached live queries (`#48`, `#78`):** Without running `update` first, repeated live crates.io queries remain slow and rate-limited.
* **Optional-dep visibility gap (`#66`, open `2021-07-18`):** Requests clearer flags distinguishing optional dependency publishers.
* **Temp-dir regression fixed (`v0.3.9`):** Cache temp files spilled into the root cache directory between `v0.3.5` and `v0.3.9`.

---

## Architectural Trade-offs and Limitations

* **Legacy `edition = "2018"` & `ureq 2.0.1`:** Older HTTP and edition pins contrast with newer Rust ecosystem baselines.
* **External CSV dump fragility:** Upstream crates.io dump format changes repeatedly broke `update` (`v0.3.7`, `v0.3.8`).
* **Crates.io-only scope:** Does not cover Git dependencies, vendored forks, or private internal registries.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Triple **`Apache-2.0`**, **`MIT`**, **`Zlib`** (`rust-secure-code`). | Missing `--offline` mode (`#97`); `edition = "2018"`. |
| Active (`v0.3.9`, `2026-12-28`); JSON export. | Crates.io CSV dump drift (`v0.3.7`, `v0.3.8`). |

| Opportunities | Threats |
| :--- | :--- |
| Pairs well with `cargo-vet` and `cargo-geiger`. | Only covers crates.io, not Git/private deps. |
| Surfaces bus-factor and account-takeover risk. | `ureq 2.x` + `csv 1.1` modernization lag. |

* **Strategic takeaway:** Keep **`cargo-supply-chain`** as an optional **`Interop`** human-risk audit tool for release readiness checks, complementing `cargo-deny` and `cargo-vet`.

---

## Competitive Positioning and TCO

| Dimension | cargo-supply-chain (`v0.3.9`) | cargo-geiger (ref) | cargo-vet (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`**, **`MIT`**, **`Zlib`** | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2018"`) | Rust | Rust | Pure Rust |
| Primary role | Crates.io publisher audit | Unsafe code counter | Audit certification | Local-first ADE |
| Published GHSAs | `0` | Refer to dossier | Refer to dossier | N/A |

* **Operational TCO:** `$0` triple-permissive OSS; periodic DB dump refresh and upstream dump-schema tracking require minor maintenance.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Security engineer:** Identifies single-maintainer or high-blast-radius crates.io publisher accounts before release.
* **Platform engineer:** Exports `cargo supply-chain json` snapshots into supply-chain risk dashboards.
* **SRE / operator:** Tracks newly added publishers across dependency bumps before upgrading production builds.
* **Developer:** Checks crate ownership signals before adopting a new third-party dependency.
* **Switching costs and lock-in:** Negligible — read-only CLI producing JSON/text reports over `Cargo.lock`.

---

## STRIDE Threat Model

| Category | Risk in cargo-supply-chain (`v0.3.9`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Stale dump misses recent publisher takeover | Record dump timestamp inside audit output |
| **Tampering** | Compromised crates.io account stays trusted | Diff `json` publisher list per PR upgrade |
| **Repudiation** | Missing audit log of publisher checks | Archive JSON snapshot in release evidence |
| **Information Disclosure** | Live API leaks workspace dep list (`#97`) | Prefer cached daily dump over live queries |
| **Denial of Service** | Crates.io dump schema drift breaks `update` | Pin `>= v0.3.9` and handle stale cache |
| **Elevation of Privilege** | Temp files written outside subdir (`v0.3.5`–`0.3.8`) | Pin **`>= v0.3.9`** and verify cache path |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Crates.io CSV dump changes schema | Medium | High | `update` fails in CI | Scheduled job alert | Upgrade past `v0.3.8` / `v0.3.9` |
| Air-gapped run triggers network call (`#97`) | Medium | Medium | Audit stalls or leaks dep names | Offline sandbox | Block egress; preload cache dump |
| Cache temp-dir leak (`v0.3.5`–`v0.3.8`) | Low | Low | Cluttered OS cache dir | Dir check | Upgrade to **`v0.3.9+`** |
| Git/private deps omitted silently | Medium | High | Blind spot in publisher graph | Coverage disclosure | Audit non-crates.io deps manually |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust security teams, open-source maintainers, and regulated enterprises vetting crates.io graphs. |
| **Positioning & Messaging** | Official Rust Secure Code WG tool exposing author and publisher surface of Cargo dependencies. |
| **Distribution & Acquisition Channels** | Distributed via crates.io and `rust-secure-code/cargo-supply-chain` (`359` stars, `20` forks). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`**, **`MIT`**, and **`Zlib`** OSS (`$0`); community WG maintenance. |
| **Sales Motion & Adoption Loop** | Complements `cargo-audit` (same `rust-secure-code` umbrella) for human-risk triage. |
| **Ecosystem, Partnerships & Moats** | Direct crates.io daily DB dump integration plus `cargo-metadata` JSON output. |
| **Retention, Expansion & Risks** | Steady niche trust, limited by missing `--offline` (`#97`), `edition = "2018"`, and dump churn. |

### Sharbh Counter-GTM Playbook

* **Privacy-preserving offline audit:** Pre-stage verified crates.io dumps inside isolated caches so dependency names never leak via live API calls (`#97`).
* **Publisher-delta PR gate:** Alert reviewers whenever a `Cargo.lock` bump introduces a brand-new publisher account.
* **Cover Git/private crates too:** Supplement crates.io checks with Sharbh's commit-signature and `cargo-deny` source-allowlist policies.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-supply-chain Effective Today

* Focused triple-permissive (**`Apache-2.0`**, **`MIT`**, **`Zlib`**) Rust Secure Code WG tool (`359` stars, `v0.3.9`) surfacing crates.io publisher ownership via cached DB dumps and JSON output.

### 2. How Sharbh Outperforms or Uses It

* **Optional human-risk `Interop`:** Feeds publisher concentration diffs into release-readiness reviews alongside `cargo-geiger` and `cargo-vet`.
* **Broader policy gate:** Adds offline enforcement, Git/private-source validation, and `cargo-deny` license gates that `cargo-supply-chain` omits.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Lack of an explicit `--offline` flag (`#97`) that guarantees zero outbound traffic.
* Fragile reliance on unversioned crates.io CSV dump columns (`v0.3.7`, `v0.3.8`).
* Crates.io-only visibility that skips Git and vendored dependencies.

---

## Primary Sources

* [rust-secure-code/cargo-supply-chain Repository (Apache-2.0 / MIT / Zlib)](https://github.com/rust-secure-code/cargo-supply-chain)
* [cargo-supply-chain `CHANGELOG.md` (`v0.3.9`)](https://github.com/rust-secure-code/cargo-supply-chain/blob/master/CHANGELOG.md)
* [Issue `#97`: Add `--offline` capability](https://github.com/rust-secure-code/cargo-supply-chain/issues/97)
* [Issue `#66`: Flag optional dependencies or publishers](https://github.com/rust-secure-code/cargo-supply-chain/issues/66)

---

## Cross-References

* [cargo-geiger Dossier](../cargo-geiger/README.md)
* [cargo-vet Dossier](../cargo-vet/README.md)
* [cargo-outdated Dossier](../cargo-outdated/README.md)
* [cargo-shear Dossier](../cargo-shear/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
