# criterion.rs

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [bheisler/criterion.rs](https://github.com/bheisler/criterion.rs) ([Criterion Book](https://bheisler.github.io/criterion.rs/book/index.html))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `resolver = "2"`, `rust-version = "1.80"`) statistics-driven micro-benchmarking workspace (`criterion`, `criterion-plot` in `plot/`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **criterion.rs** (`bheisler/criterion.rs`, alias `japaric/criterion.rs`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `bheisler/criterion.rs` | SPDX `Apache-2.0` | release `0.7.0` | stars `5567` | pushed `2026-04-23` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Executes under `cargo bench` with filtering, baseline save/compare, and `--quick` flags. |
| **TUI** | None | Colored terminal summary output via `anes 0.1.4` only. |
| **Desktop GUI** | None | No bundled desktop shell. |
| **IDE** | None | No bundled IDE extension. |
| **Web** | Partial | Generates static HTML/SVG benchmark reports (`tinytemplate 1.1`, `plotters ^0.3.2`, `criterion-plot`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `5,567` stars, `363` forks, `221` open issues, and `21` open PRs on `bheisler/criterion.rs` (`master` branch, HEAD `3dbc6c618a` committed `2025-11-29`, pushed `2026-04-23`; alias `japaric/criterion.rs`).
* **Verified releases / tags:** Latest tag **`0.7.0`** (`2025-07-25`, `#878`), after `0.6.0`, `0.5.1`, `0.5.0`, and `0.4.0`.
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `.typos.toml`, `bencher_compat/`, and `book/`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Two-crate workspace (`criterion`, `criterion-plot` in `plot/`):** Separates statistical sampling and baseline management from plotting primitives (`resolver = "2"`, `edition = "2021"`, `rust-version = "1.80"`).
* **Bootstrap regression detection:** Compares current benchmark distributions against saved baselines (`target/criterion/`) to flag statistically meaningful speedups or regressions.
* **Report rendering stack (`tinytemplate 1.1`, `plotters ^0.3.2`, `anes 0.1.4`):** Emits terminal summaries and static HTML/SVG charts without any live server.
* **Baseline serialization (`ciborium 0.2.0`, `serde 1.0.100`, `serde_json 1.0.100`):** Stores historical benchmark samples in compact CBOR and JSON artifacts.
* **Async runtime adapters (optional `tokio`, `smol`, `futures`, `async-std`):** Benchmarks async workloads directly inside `cargo bench` harnesses.
* **Parallel and CSV export features (optional `rayon`, `csv`):** Speeds up statistical analysis and exports raw timing tables for external reports.
* **Deterministic sampling helpers (`oorandom 11.1`, `cast 0.3`, `num-traits 0.2`, `itertools 0.13`):** Computes outlier classifications, percentiles, and confidence intervals deterministically.
* **CLI and traversal helpers (`clap 4.5`, `walkdir 2.3`, `regex 1.5.1`):** Filters benchmark groups and manages baseline directories cleanly.
* **Migration bridge (`bencher_compat/`):** Offers drop-in compatibility for legacy `bencher` benchmark suites.
* **Documentation and hygiene (`.typos.toml`, `book/`):** Maintains a full user guide and automated repository spell checks.
* **Why Sharbh uses it as Interop:** **`criterion.rs`** is strictly a `[dev-dependencies]` micro-benchmarking **`Interop`** harness; Sharbh keeps zero benchmark crate dependencies inside production binaries.

```mermaid
flowchart LR
    Bench["cargo bench (benches/*.rs)"] --> Sample["criterion 0.7.0 Statistical Sampler"]
    Sample --> Store["ciborium / serde_json Baselines"]
    Sample --> Plot["criterion-plot / plotters / tinytemplate"]
    Plot --> Report["Static HTML / SVG Report + ANSI Summary"]
    Sharbh["Sharbh / srx-bench (Optional Bench Interop)"] --> Sample
```

---

## Release Notes and Feature Evolution

* **`0.7.0` (`2025-07-25`, `#878`, `master` `3dbc6c618a` `2025-11-29`, `5,567` stars, `Apache-2.0` / `MIT`):** Bumped `criterion` and `criterion-plot` versions (`#878`) on Edition 2021 (`rust-version = "1.80"`).
* **Mature release history:** Followed `0.6.0`, `0.5.1`, `0.5.0`, and `0.4.0` with ongoing repo maintenance through `2026-04-23`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Benchmark builders in Rust (`Criterion::default()`), CLI flags (`--save-baseline`, `--baseline`, `--quick`, `--plotting-backend`), and `CRITERION_DEBUG`.
* **Trust scope:** Executes benchmark targets as native host binaries inside `cargo bench`; never run untrusted PR benchmarks outside isolated hardware runners.
* **Keybindings:** None; CLI and static HTML outputs only.

---

## Developer Workflow Analysis

1. **Scope to dev-dependencies:** Add `criterion = "0.7"` strictly under `[dev-dependencies]` with `harness = false`.
2. **Capture baseline:** Run `cargo bench -- --save-baseline main` on pinned quiet hardware.
3. **Compare branch:** Run `cargo bench -- --baseline main` to isolate statistically significant regressions.
4. **Evaluate lighter option:** Consider `divan` when fast compile times or built-in allocation counts matter more than HTML plots.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `5,567` stars, `363` forks, `221` open issues, and `21` open PRs on `bheisler/criterion.rs` (`Apache-2.0` and `MIT`).
* **Harness compile/run overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (`[dev-dependencies]` bench harness only).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `bheisler/criterion.rs`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Heavy dependency footprint:** Optional `plotters`, `rayon`, `serde`, `ciborium`, and `tinytemplate` inflate clean `cargo bench` compile times compared to `divan`.
* **Noisy CI runners:** Shared cloud VMs trigger false-positive regression warnings due to CPU throttling and noisy neighbors.

---

## Architectural Trade-offs and Limitations

* **Rich statistical reports vs. compile weight:** Generates full HTML/SVG charts and CBOR baselines, yet pulls far more crates than `divan`.
* **Stable Rust support vs. built-in `libtest` bench:** Runs on stable `1.80+` without nightly `#[bench]`, eliminating compiler-channel lock-in.
* **External `Interop` vs. production linkage:** Strictly isolated to `benches/` targets so release binaries stay lean.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `5,567` stars, `0` GHSAs. | Heavy compile footprint vs. `divan`. |
| Stable Rust `1.80`, HTML plots, async adapters. | `221` open issues, no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Industry-standard statistical baseline diffing. | Noisy shared CI produces flaky thresholds. |
| Seamless `bencher_compat` migration bridge. | Lightweight newcomers like `divan` win DX. |

* **Strategic takeaway:** Keep **`criterion.rs`** strictly as an optional `[dev-dependencies]` benchmarking **`Interop`** harness for deep statistical baselines.

---

## Competitive Positioning and TCO

| Dimension | criterion.rs (`0.7.0`) | divan (`v0.1.21`) | flamegraph (`v0.6.15`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Statistical micro-bench | Macro + alloc micro-bench | CPU flamegraph wrapper | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; minor CI compute cost from compiling plotting crates.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Tracks regression trends on core parser, rope, and CRDT hot paths across release candidates.
* **SRE / operator:** Exports CSV and JSON latency distributions from dedicated benchmark hosts into audit artifacts.
* **Developer:** Validates algorithmic speedups objectively with confidence intervals before opening PRs.
* **Switching costs and lock-in:** Low — `benches/*.rs` files stay standalone dev targets; migration friction is low, and churn triggers include slow compile times pushing teams toward `divan` or custom `hyperfine` CLI benchmarks.

---

## STRIDE Threat Model

| Category | Risk in criterion.rs (`0.7.0`) | Mitigation in Sharbh (`srx` / Bench Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Redirected slug (`japaric/criterion.rs`) | Pin `bheisler/criterion.rs` in `Cargo.lock` |
| **Tampering** | Stale baseline files skew comparison | Store baseline SHA alongside archived reports |
| **Repudiation** | Unreproducible bench result from noisy VM | Record CPU model, profile, and commit SHA |
| **Information Disclosure** | Benchmark fixtures read host env secrets | Run `cargo bench` inside secret-free environment |
| **Denial of Service** | Massive report directory fills disk | Prune `target/criterion/` between CI runs |
| **Elevation of Privilege** | Untrusted PR benchmark runs arbitrary code | Never run untrusted `benches/` on privileged hosts |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Noisy VM causes false regression alert | Low | High | Wasted triage time | High variance / outlier % | Re-run on pinned quiet host |
| Plotting crate bloat slows CI compile | Low | Medium | Longer bench job time | Cargo timing log | Disable default plot features or use `divan` |
| Corrupt baseline JSON/CBOR file | Low | Low | Baseline compare fails | Parse error | Delete `target/criterion/` and recapture |
| Missing `SECURITY.md` disclosure | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust library, runtime, database, and compiler teams tracking microsecond regressions. |
| **Positioning & Messaging** | Canonical statistics-driven benchmarking harness for stable Rust. |
| **Distribution & Acquisition Channels** | Distributed via `bheisler/criterion.rs` (`5,567` stars), crates.io, and the Criterion Book. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Featured across the Rust Performance Book and major OSS repositories. |
| **Ecosystem, Partnerships & Moats** | Mature baseline format, HTML/SVG reports, and optional async runtime adapters. |
| **Retention, Expansion & Risks** | Deeply entrenched incumbent facing DX competition from leaner `divan`. |

### Sharbh Counter-GTM Playbook

* **Dev-only isolation:** Keep `criterion` strictly inside `[dev-dependencies]` with zero runtime linkage.
* **Choose right tool:** Pair `criterion` (HTML/statistical baselines) with `divan` (allocations/fast compiles) and `flamegraph` (CPU stacks).
* **Alias hygiene:** Record `japaric/criterion.rs` -> `bheisler/criterion.rs` inside `dossiers/sources.md`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes criterion.rs Effective Today

* Industry-standard **`Apache-2.0`** and **`MIT`** Rust benchmarking suite (`5,567` stars, `363` forks, `0.7.0`) on Edition 2021 (`rust-version = "1.80"`), delivering bootstrap regression statistics, `ciborium`/`serde_json` baselines, `plotters`/`criterion-plot` charts, async adapters, `bencher_compat/`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Optional `[dev-dependencies]` `Interop`:** Measures latency budgets for Sharbh parser, terminal, and daemon hot paths without adding release weight.
* **Quiet-host discipline:** Runs baselines on controlled hosts rather than gating PRs on noisy cloud VMs.
* **Provenance clarity:** Tracks redirect alias `japaric/criterion.rs` cleanly inside `dossiers/sources.md`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Inflating workspace compile times with unnecessary plotting dependencies in routine CI jobs.
* Treating noisy shared-VM microbenchmark diffs as deterministic pass/fail merge gates.
* Missing root `SECURITY.md` disclosure policy in widely used Rust dev tooling.

---

## Primary Sources

* [bheisler/criterion.rs Repository (Apache-2.0 / MIT)](https://github.com/bheisler/criterion.rs)
* [criterion.rs `0.7.0` Tag](https://github.com/bheisler/criterion.rs/releases/tag/0.7.0)
* [Criterion.rs Book](https://bheisler.github.io/criterion.rs/book/index.html)

---

## Cross-References

* [divan Dossier](../divan/README.md)
* [flamegraph Dossier](../flamegraph/README.md)
* [cargo-bloat Dossier](../cargo-bloat/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
