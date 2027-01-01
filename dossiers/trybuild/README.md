# trybuild

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [dtolnay/trybuild](https://github.com/dtolnay/trybuild) ([docs.rs](https://docs.rs/trybuild))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.88"`) compile-fail UI test harness (`glob 0.3`, `serde 1.0.194`, `serde_json 1.0.110`, `target-tuple 1.0`, `termcolor 1.0.4`, `toml 1`, optional `diff` via `dissimilar 1.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **trybuild** (`dtolnay/trybuild`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `dtolnay/trybuild` | SPDX `Apache-2.0` | release `1.0.128` | stars `1019` | pushed `2026-12-16` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Runs inside standard `cargo test` harnesses with `TRYBUILD=overwrite` env control; no standalone binary. |
| **TUI** | None | Static colored compiler-diagnostic diff output (`termcolor 1.0.4`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | API docs hosted on `docs.rs/trybuild` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,019` stars, `91` forks, `27` open issues, and `5` open PRs on `dtolnay/trybuild` (`master` branch, HEAD `c224867ff6` committed and pushed `2026-12-16`).
* **Verified releases:** Latest **`1.0.128`** (`2026-12-16`), after `1.0.127` (`2026-12-16`), `1.0.126` (`2026-11-30`), and `1.0.125` (`2026-11-16`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Compile-fail diagnostic testing (`TestCases::compile_fail`):** Compiles Rust snippet files inside an isolated temporary crate, checks that compilation fails, and snapshots exact normalized `rustc` diagnostics to `.stderr` files.
* **Compile-pass verification (`TestCases::pass`):** Confirms valid macro or type-level API usages continue compiling across refactors in the same harness.
* **Snapshot refresh workflow (`TRYBUILD=overwrite`):** Regenerates `.stderr` baseline files cleanly after intentional diagnostic improvements or compiler upgrades.
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.88"`):** Maintained directly by David Tolnay (`serde`, `anyhow`, `cargo-llvm-lines`).
* **Compact dependency graph:** Pulls only `glob 0.3`, `serde 1.0.194`, `serde_derive 1.0.194`, `serde_json 1.0.110`, `target-tuple 1.0`, `termcolor 1.0.4`, and `toml 1`.
* **Optional inline diff highlighting (`diff` feature):** Enables `dissimilar 1.0` (Unix-only) to highlight exact character-level mismatches between expected and actual compiler output.
* **Fuzz-tested normalizer (`fuzz/`):** Hardens compiler output normalization against unusual `rustc` diagnostic formatting.
* **Type-safety invariant enforcement:** Lets library authors prove dangerous API calls (such as unsealed capability handles or lifetime escapes) fail to compile permanently.
* **Dev-dependency-only footprint:** Added solely under `[dev-dependencies]`; zero bytes enter production release binaries.
* **Cross-version `rustc` sensitivity:** Because `rustc` tweaks wording and spans across releases, CI typically pins `trybuild` compile-fail checks to one exact stable toolchain version.
* **Why Sharbh uses it as Interop:** Sharbh uses pure-Rust type-state safety invariants across `srx-*` crates; **`trybuild`** serves as a dev-only **`Interop`** test harness confirming forbidden calls fail at compile time.

```mermaid
flowchart LR
    Case["tests/ui/*.rs + *.stderr"] --> TB["trybuild 1.0.128 (cargo test)"]
    TB --> Build["Temp Crate rustc Invocation"]
    Build --> Norm["Normalize Diagnostics (fuzz/ Tested)"]
    Norm --> Diff["Compare vs .stderr (TRYBUILD=overwrite)"]
    Diff --> Gate["Pinned Stable Toolchain CI Gate"]
    Sharbh["Sharbh / srx-tests (Dev-Only Interop)"] --> TB
```

---

## Release Notes and Feature Evolution

* **`1.0.128` (`2026-12-16`, `master` `c224867ff6`, `1,019` stars, `Apache-2.0` / `MIT`):** High-frequency maintenance cadence (`1.0.128` and `1.0.127` both `2026-12-16`).
* **Late-2026 series:** Followed `1.0.126` (`2026-11-30`) and `1.0.125` (`2026-11-16`), keeping diagnostic normalization current with Rust `1.88`–`1.100.x`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `TestCases::new()` inside `tests/*.rs`, `.stderr` snapshot fixtures, optional `diff` Cargo feature, and `TRYBUILD=overwrite` environment variable.
* **Trust scope:** Dev-dependency-only compile harness invoked during `cargo test`; executes the project's own proc-macros and `build.rs` inside temporary target directories.
* **Keybindings:** Non-interactive test runner output only.

---

## Developer Workflow Analysis

1. **Pin one `rustc` version in UI CI:** Gate `.stderr` snapshot tests on a pinned stable toolchain so unrelated compiler message tweaks do not break PRs.
2. **Enforce compile-fail security invariants:** Write `trybuild` tests proving forbidden cross-boundary calls (e.g., passing secrets into child contexts) fail to compile.
3. **Refresh snapshots deliberately:** Review every `git diff` after running `TRYBUILD=overwrite` on toolchain upgrades.
4. **Keep out of `[dependencies]`:** Add strictly under `[dev-dependencies]` so zero test code ships in `srxd`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,019` stars, `91` forks, `27` open issues, and `5` open PRs on `dtolnay/trybuild` (`Apache-2.0` and `MIT`).
* **UI compile wall time & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Release velocity:** `4` tags across 30 days (`1.0.125`–`1.0.128`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Diagnostic churn across `rustc` releases:** Users frequently need `TRYBUILD=overwrite` updates whenever upstream Rust rewords errors or adjusts spans.
* **Temp-build compile overhead:** Building multiple UI snippets invokes `rustc` repeatedly, slowing uncached CI runs.
* **Experimental Unix-only `diff` feature:** `dissimilar 1.0` highlighting remains Unix-only (`diff` feature flag).

---

## Architectural Trade-offs and Limitations

* **Compiler-verified negative tests vs. snapshot maintenance cost:** Unmatched confidence for macro and type-state invariants, traded against periodic `.stderr` refreshes on `rustc` bumps.
* **Temporary crate isolation vs. incremental build speed:** Prevents fixture interference at the cost of extra compilation time during full test sweeps.
* **Compile-time only:** Does not test runtime behavior or concurrency (pair with unit tests, `loom`, and `cargo-careful`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `1,019` stars, `0` GHSAs. | `.stderr` churn on every `rustc` bump. |
| `edition = "2024"`, `fuzz/` normalizer, dtolnay. | No root `SECURITY.md`; Unix-only `diff` feature. |

| Opportunities | Threats |
| :--- | :--- |
| Proves Sharbh type-state invariants fail closed. | Slow CI runs if UI suites grow huge. |
| Rapid updates track Rust `1.100.x` diagnostics. | Unpinned toolchains flake contributor PRs. |

* **Strategic takeaway:** Keep **`trybuild`** strictly as a dev-only **`Interop`** test harness confirming critical Sharbh security invariants fail at compile time.

---

## Competitive Positioning and TCO

| Dimension | trybuild (`1.0.128`) | cargo-public-api (`v0.53.0`) | cargo-llvm-lines (`0.4.48`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (6 crates) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Compile-fail UI test harness | Public API diff checker | LLVM IR line counter | Local-first ADE |
| Runtime cost | `0` (`[dev-dependencies]`) | `0` (CLI) | `0` (CLI) | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual-permissive license; turns fragile code-review assumptions about "impossible API misuse" into automated compile-fail tests.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer / proc-macro author:** Tests exact error spans and diagnostic wording returned to users on invalid macro inputs.
* **Platform engineer / API designer:** Proves forbidden capability or lifetime escapes cannot compile across future refactors.
* **SRE / CI maintainer:** Runs reproducible negative tests cleanly under standard `cargo test` with `TRYBUILD=overwrite` updates.
* **Switching costs and lock-in:** Low — plain `.rs` and `.stderr` fixture files stay portable across alternative harnesses (`ui_test`); migration friction is small, and churn triggers include high `.stderr` churn on unpinned compilers or slow CI wall-clock times.

---

## STRIDE Threat Model

| Category | Risk in trybuild (`1.0.128`) | Mitigation in Sharbh (`srx` / Dev Tests) |
| :--- | :--- | :--- |
| **Spoofing** | Stale `.stderr` masks wrong error cause | Pin exact `rustc` + review `TRYBUILD=overwrite` diffs |
| **Tampering** | Malicious snippet runs proc-macro at test time | Same trust boundary as `cargo test` |
| **Repudiation** | Unpinned compiler breaks test repeatability | Record pinned toolchain version in CI |
| **Information Disclosure** | None (local dev-dependency test harness) | Keep test snippets free of real secrets |
| **Denial of Service** | Massive UI suite stalls CI runners | Keep compile-fail suites targeted and small |
| **Elevation of Privilege** | Runs crate `build.rs` during temp builds | Execute inside standard CI isolation |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpinned `rustc` breaks `.stderr` | Low | High | Red CI on toolchain bump | Diff mismatch | Pin UI job or run `TRYBUILD=overwrite` |
| Slow temp-crate compilation | Low | Medium | Longer PR checks | CI timer | Scope UI tests to high-value invariants |
| Windows missing `diff` highlight | Low | Low | Plain diff output | Feature check | Keep `diff` feature Unix-optional |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor `dtolnay/trybuild` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust proc-macro authors, library maintainers, and type-state API designers. |
| **Positioning & Messaging** | Standard compile-fail UI testing harness with snapshot `.stderr` diffs inside `cargo test`. |
| **Distribution & Acquisition Channels** | Distributed via `dtolnay/trybuild` (`1,019` stars) and crates.io (`1.0.128`). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); maintained by David Tolnay. |
| **Sales Motion & Adoption Loop** | De-facto standard cited across Rust macro books and `serde`/`thiserror` ecosystems. |
| **Ecosystem, Partnerships & Moats** | Proven diagnostic normalization (`fuzz/`), `TRYBUILD=overwrite`, and instant `docs.rs` familiarity. |
| **Retention, Expansion & Risks** | Deep ecosystem entrenchment; `rustc` diagnostic wording churn requires disciplined CI pinning. |

### Sharbh Counter-GTM Playbook

* **Use for fail-closed invariants:** Test that unverified capabilities and leaked secret wrappers fail to compile in `srx-*` crates.
* **Isolate to pinned CI lane:** Run `.stderr` comparison strictly on one pinned Rust toolchain to eliminate contributor noise.
* **Zero shipping overhead:** Keep strictly under `[dev-dependencies]` outside release artifacts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes trybuild Effective Today

* De-facto dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust `edition = "2024"` compile-fail harness (`1,019` stars, `1.0.128`, `0` GHSAs) with `fuzz/`-tested diagnostic normalization, `TRYBUILD=overwrite`, and zero runtime cost.

### 2. How Sharbh Outperforms or Uses It

* **Dev-only invariant `Interop`:** Verifies Sharbh's type-state security boundaries cannot be bypassed by callers or future refactors.
* **Pinned CI discipline:** Eliminates false-positive diagnostic churn by gating `.stderr` snapshots on a single pinned compiler lane.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Unpinned compiler diagnostic drift disrupting everyday PR checks.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [dtolnay/trybuild Repository (Apache-2.0 / MIT)](https://github.com/dtolnay/trybuild)
* [trybuild `1.0.128` Release Notes](https://github.com/dtolnay/trybuild/releases/tag/1.0.128)
* [trybuild Documentation on docs.rs](https://docs.rs/trybuild)

---

## Cross-References

* [cargo-public-api Dossier](../cargo-public-api/README.md)
* [cargo-llvm-lines Dossier](../cargo-llvm-lines/README.md)
* [cargo-bisect-rustc Dossier](../cargo-bisect-rustc/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)