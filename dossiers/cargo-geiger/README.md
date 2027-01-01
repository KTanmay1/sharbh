# cargo-geiger

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [geiger-rs/cargo-geiger](https://github.com/geiger-rs/cargo-geiger) ([crates.io](https://crates.io/crates/cargo-geiger))
* **Access & License:** Open-source permissive, **`Apache-2.0`** and **`MIT`** verified from `cargo-geiger/Cargo.toml` (GitHub API reports `null`)
* **Language / Stack:** **Rust** 3-crate workspace (`cargo-geiger`, `cargo-geiger-serde`, `geiger`, `edition = "2018"`, `rust-version = "1.97"`) detecting `unsafe` usage across dependency graphs (`cargo 0.96.0`, `krates 0.18.1`, `petgraph 0.7.1`, `rayon 1.10.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-geiger** (`geiger-rs/cargo-geiger`, redirect alias `rust-secure-code/cargo-geiger`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `geiger-rs/cargo-geiger` | SPDX `Apache-2.0` | release `geiger-0.14.0` | stars `1673` | pushed `2026-10-14` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo geiger` subcommand counting `unsafe` functions, impls, expressions, and traits across dependency trees. |
| **TUI** | None | Static colored terminal table (`colored 3.0.0`, `console 0.15.11`) and JSON output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Published via `crates.io/crates/cargo-geiger` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,673` stars, `83` forks, `50` open issues, and `8` open PRs on `geiger-rs/cargo-geiger` (`master` branch, HEAD `118a9a2812` committed `2026-10-12`, `#586`, pushed `2026-10-14`; redirect alias `rust-secure-code/cargo-geiger`).
* **Verified releases:** Latest **`geiger-0.14.0`** (`2026-10-12`), after `cargo-geiger-0.13.0` (`2025-08-31`), `cargo-geiger-0.12.0` (`2025-04-10`), and `cargo-geiger@v0.11.7` (`2023-12-12`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **3-crate Rust workspace:** Splits AST scanning (`geiger 0.5.0`), serialization (`cargo-geiger-serde 0.3.0`), and Cargo integration (`cargo-geiger 0.14.0`).
* **Verified dual license (`Cargo.toml`):** GitHub API returns `null` because no root `LICENSE` file exists, yet `cargo-geiger/Cargo.toml` declares **`Apache-2.0`** and **`MIT`**.
* **Dependency-graph `unsafe` counter (`krates 0.18.1`, `petgraph 0.7.1`):** Walks resolved crate graphs and summarizes which `unsafe` blocks are built vs. merely present in source trees.
* **Parallel file scanning (`rayon 1.10.0`, `walkdir 2.5.0`):** Counts `unsafe` functions, expressions, impls, traits, and methods concurrently.
* **Embedded `cargo 0.96.0` coupling:** Embeds the full Cargo library crate, forcing high MSRV (`rust-version = "1.97"`) and heavy compilation times.
* **Optional `vendored-openssl` feature:** Inherited transitively from `cargo/vendored-openssl` for Linux builds without system OpenSSL.
* **Experimental maintenance badge:** `Cargo.toml` explicitly flags `maintenance = { status = "experimental" }`, signaling slower release frequency.
* **Stale `repository` metadata:** `cargo-geiger/Cargo.toml` still points to `rust-secure-code/cargo-geiger` despite transfer to `geiger-rs/cargo-geiger`.
* **Legacy `edition = "2018"` baseline:** Contrasts sharply with its modern `rust-version = "1.97"` floor driven by `cargo 0.96.0`.
* **Isolated fixture suite (`test_crates/`):** Excludes 7 test fixtures (`test1`–`test7`) from the root workspace lockfile.
* **Why Sharbh uses it as Interop:** Sharbh enforces `#![forbid(unsafe_code)]` / `#![deny(unsafe_code)]` on workspace crates natively; **`cargo-geiger`** serves strictly as a periodic external **`Interop`** dependency audit CLI.

```mermaid
flowchart LR
    WS["Cargo.toml + Cargo.lock"] --> CG["cargo geiger 0.14.0 (cargo 0.96.0)"]
    CG --> Graph["krates 0.18.1 + petgraph 0.7.1"]
    Graph --> Scan["geiger 0.5.0 + rayon 1.10.0"]
    Scan --> Out["Unsafe Usage Report / JSON (serde 0.3.0)"]
    Sharbh["Sharbh / srx-audit (Unsafe Audit Interop)"] --> CG
```

---

## Release Notes and Feature Evolution

* **`geiger-0.14.0` (`2026-10-12`, `master` `118a9a2812`, pushed `2026-10-14`, `1,673` stars, `Apache-2.0` / `MIT`):** Updated embedded `cargo 0.96.0` and raised MSRV to `rust-version = "1.97"` (`#586`).
* **Yearly release cadence:** Followed `cargo-geiger-0.13.0` (`2025-08-31`), `cargo-geiger-0.12.0` (`2025-04-10`), and `cargo-geiger@v0.11.7` (`2023-12-12`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags parsed via `pico-args 0.5.0` (`--output-format`, `--all-features`, `--forbid-only`), plus JSON output via `cargo-geiger-serde 0.3.0`.
* **Trust scope:** Developer/CI static audit binary; note it pulls `cargo 0.96.0` (including OpenSSL/TLS transitive crates) and lacks a root `LICENSE` text file.
* **Keybindings:** Non-interactive CLI output only.

---

## Developer Workflow Analysis

1. **Run periodic unsafe-surface sweeps:** Execute `cargo geiger --output-format Json` across new `Foundation` crate evaluations to rank `unsafe` density.
2. **Do not treat counts as risk proofs:** Combine `cargo-geiger` output with `miri`, `cargo-careful`, and manual soundness review — one bad `unsafe` line outweighs fifty audited ones.
3. **Expect heavy compile times:** Pull prebuilt or cached CI builds because `cargo 0.96.0` is large (`rust-version = "1.97"`).
4. **Watch missing root `LICENSE`:** Note GitHub API reports `null` for `geiger-rs/cargo-geiger`; verify `Cargo.toml` license tags directly.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,673` stars, `83` forks, `50` open issues, and `8` open PRs on `geiger-rs/cargo-geiger` (alias `rust-secure-code/cargo-geiger`).
* **Scan latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Release frequency:** Roughly annual (`0.11.7` -> `0.12.0` -> `0.13.0` -> `0.14.0`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** and **no root `LICENSE`** file (dual license verified via `Cargo.toml`).
* **Slow experimental cadence:** `maintenance = { status = "experimental" }` and annual tags lag Cargo churn.
* **High MSRV & heavy `cargo` dep:** Embedding `cargo 0.96.0` pulls large native/OpenSSL trees and forces `rust-version = "1.97"`.
* **Macro blind spots:** Syntactic/AST scanning can miss `unsafe` blocks generated dynamically by proc-macros or hidden inside FFI C libraries.

---

## Architectural Trade-offs and Limitations

* **Dependency-wide `unsafe` visibility vs. macro/C blind spots:** Surfaces counts across hundreds of crates fast, yet cannot prove soundness or inspect linked C code.
* **Embedded `cargo 0.96.0` accuracy vs. heavy build footprint:** Accurately mirrors Cargo's feature graph at the cost of huge dependencies and `1.97` MSRV.
* **Annual maintenance vs. active ecosystem:** Useful as an occasional triage lens rather than a blocking PR gate.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `1,673` stars, **`Apache-2.0`**/`MIT`, `0` GHSAs. | No root `LICENSE`/`SECURITY.md`; annual tags. |
| Dependency-graph `unsafe` counts + JSON. | Heavy `cargo 0.96.0` dep; `1.97` MSRV; `experimental`. |

| Opportunities | Threats |
| :--- | :--- |
| Fast triage for new `Foundation` crate reviews. | False security from low raw `unsafe` counts. |
| JSON output feeds audit dashboards. | Stale `edition = "2018"` / macro blind spots. |

* **Strategic takeaway:** Keep **`cargo-geiger`** strictly as a periodic external **`Interop`** audit tool; rely on `miri`, `cargo-careful`, and `#![forbid(unsafe_code)]` for real assurance.

---

## Competitive Positioning and TCO

| Dimension | cargo-geiger (`0.14.0`) | cargo-careful (ref) | cargo-msrv (`v0.20.0-beta.7`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2018"`, `1.97`) | Rust (`edition = "2021"`) | Rust (9 crates, `1.97`) | Pure Rust |
| Primary role | `unsafe` usage counter | Checked-`std` UB runner | MSRV finder/verifier | Local-first ADE |
| Release cadence | Annual | Semi-annual | Monthly betas | N/A |

* **Operational TCO:** `$0` dual-permissive license; speeds initial dependency audits without replacing human unsafe review.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Security engineer:** Ranks transitive Rust dependencies by `unsafe` density during supply-chain intake reviews.
* **Platform engineer:** Flags crates introducing unexpected `unsafe` blocks into previously pure-safe workspaces.
* **Developer:** Exports JSON `unsafe` summaries via `cargo-geiger-serde` to track reduction trends over time.
* **SRE / operator:** Monitors `rust-version = "1.97"` toolchain pins inside audit CI jobs.
* **Switching costs and lock-in:** Negligible — zero runtime or manifest dependency; migration friction stays tiny, and churn triggers include slow `cargo 0.96.0` updates or proc-macro `unsafe` blind spots.

---

## STRIDE Threat Model

| Category | Risk in cargo-geiger (`0.14.0`) | Mitigation in Sharbh (`srx` / Audit CI) |
| :--- | :--- | :--- |
| **Spoofing** | Stale repo URL confuses dependency lookup | Track `rust-secure-code/` -> `geiger-rs/` alias |
| **Tampering** | Macro-hidden `unsafe` evades AST counter | Pair with `miri` & manual unsafe review |
| **Repudiation** | Missing root `LICENSE` trips automated scanners | Document verified `Cargo.toml` dual license |
| **Information Disclosure** | None (purely local static scanner) | Keep private crate audit JSON internal |
| **Denial of Service** | Compiling `cargo 0.96.0` slows CI runners | Run periodically, not on every PR |
| **Elevation of Privilege** | Embedded `cargo` resolves untrusted repos | Audit only vetted manifests in isolated CI |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| False confidence from `0` count | Medium | Medium | Missed C FFI / macro UB | Soundness review | Pair with `miri` + `cargo-careful` |
| Automated license scanner flags `null` | Low | High | CI hygiene alert | API check | Cite `cargo-geiger/Cargo.toml` |
| Heavy `cargo 0.96.0` compile failure | Low | Medium | Failed audit job | Build error | Update or run cached binary |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track `geiger-rs` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust security auditors, library evaluators, and safety-minded engineering teams. |
| **Positioning & Messaging** | Quick Geiger-counter visibility into `unsafe` Rust across an entire dependency tree. |
| **Distribution & Acquisition Channels** | Distributed via `geiger-rs/cargo-geiger` (`1,673` stars) and crates.io (`0.14.0`). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained (`experimental`). |
| **Sales Motion & Adoption Loop** | Viral crates.io adoption during Rust supply-chain and `unsafe` hygiene reviews. |
| **Ecosystem, Partnerships & Moats** | Well-known brand and `cargo-geiger-serde` JSON schema (`1,673` stars). |
| **Retention, Expansion & Risks** | High name recognition; annual maintenance, missing root `LICENSE`, and `cargo` dep drag growth. |

### Sharbh Counter-GTM Playbook

* **Do not equate counts with safety:** Use `cargo-geiger` only for triage; enforce `#![forbid(unsafe_code)]`, `miri`, and `cargo-careful` for real guarantees.
* **Track redirect lineage:** Record `rust-secure-code/cargo-geiger` -> `geiger-rs/cargo-geiger` inside `dossiers/sources.md`.
* **Periodic lane only:** Keep heavy `cargo 0.96.0` compilation off hot PR paths.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-geiger Effective Today

* Widely known dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust `unsafe` counter (`1,673` stars, `geiger-0.14.0`, `0` GHSAs) using `krates 0.18.1`, `petgraph 0.7.1`, and `rayon 1.10.0` with JSON output (`cargo-geiger-serde 0.3.0`).

### 2. How Sharbh Outperforms or Uses It

* **Periodic intake `Interop`:** Ranks `unsafe` density across candidate `Foundation` crates without entering Sharbh's runtime dependency tree.
* **Real safety enforcement:** Backed by `#![deny(unsafe_code)]`, `miri`, `loom`, and `cargo-careful` instead of raw keyword counts.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Missing root `LICENSE` and `SECURITY.md` files causing automated `null` license reports.
* Stale `repository` URL (`rust-secure-code/cargo-geiger`) and `edition = "2018"` / `experimental` maintenance lag.
* Heavy embedded `cargo 0.96.0` dependency inflating audit build times and MSRV (`1.97`).

---

## Primary Sources

* [geiger-rs/cargo-geiger Repository](https://github.com/geiger-rs/cargo-geiger)
* [cargo-geiger `Cargo.toml` (Apache-2.0 / MIT)](https://github.com/geiger-rs/cargo-geiger/blob/master/cargo-geiger/Cargo.toml)
* [cargo-geiger `geiger-0.14.0` Release Notes](https://github.com/geiger-rs/cargo-geiger/releases/tag/geiger-0.14.0)

---

## Cross-References

* [cargo-auditable Dossier](../cargo-auditable/README.md)
* [cargo-careful Dossier](../cargo-careful/README.md)
* [miri Dossier](../miri/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)