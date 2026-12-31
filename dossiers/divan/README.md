# divan

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [nvzqz/divan](https://github.com/nvzqz/divan) ([divan Introduction](https://nikolaivazquez.com/blog/divan/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `rust-version = "1.80.0"`) lightweight benchmarking library and proc-macro crate (`divan`, `divan-macros`, `AllocProfiler`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **divan** (`nvzqz/divan`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `nvzqz/divan` | SPDX `Apache-2.0` | release `v0.1.21` | stars `1496` | pushed `2026-07-19` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Runs under `cargo bench` with hierarchical tree output, filtering, and allocation columns. |
| **TUI** | None | Clean terminal summary tree; no interactive UI. |
| **Desktop GUI** | None | No bundled desktop app. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Blog/docs only; no HTML report generator. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,496` stars, `47` forks, `56` open issues, and `6` open PRs on `nvzqz/divan` (`main` branch, HEAD `55ec68e315` committed and pushed `2026-07-19`).
* **Verified releases / tags:** Latest tag **`v0.1.21`** (`2025-04-10`), after `v0.1.20`, `v0.1.19`, `v0.1.18`, and `v0.1.17`.
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `WANTED.md` and `rustfmt.toml`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Attribute-macro ergonomics (`divan-macros =0.1.21`, `#[divan::bench]`):** Declares parameterized, generic, and grouped benchmarks directly with concise attributes instead of verbose boilerplate closures.
* **Built-in allocation profiling (`AllocProfiler`):** Wraps global allocators (including `mimalloc 0.1` in dev tests) to measure alloc/dealloc/realloc counts and byte totals per iteration.
* **Tiny dependency footprint (`clap 4`, `condtype 1.3`, `cfg-if 1`, `regex-lite 0.1`):** Compiles far faster than `criterion.rs` by skipping plotting, CBOR, and template crates.
* **Multi-threaded contention benchmarks:** Supports sweeping thread counts natively to expose lock contention and allocator scaling bottlenecks.
* **macOS static TLS optimization (`dyn_thread_local` feature):** Uses x86_64 macOS TLS key 11 static thread-local fast path by default, with `dyn_thread_local` opt-out for dynamic allocation.
* **Four-member workspace (`divan`, `macros/`, `examples/`, `internal_benches/`):** Separates proc-macro codegen cleanly from runtime timing harness and self-benchmarks.
* **Unix timing primitives (`libc 0.2.148`):** Queries low-overhead OS clock and thread APIs directly on Unix hosts.
* **CLI help features (`default = ["wrap_help"]`, `help`):** Allows stripping CLI help wrapping to shrink benchmark compile graphs further.
* **Edition and MSRV (`edition = "2021"`, `rust-version = "1.80.0"`):** Tracks well below Sharbh's rolling `1.92.0+` floor.
* **Open roadmap (`WANTED.md`):** Documents desired statistical and baseline-comparison features openly.
* **Why Sharbh uses it as Interop:** **`divan`** is strictly an optional `[dev-dependencies]` benchmarking **`Interop`** tool for allocation and hot-path checks.

```mermaid
flowchart LR
    Attr["#[divan::bench] / divan-macros"] --> Runner["divan Harness (v0.1.21)"]
    Runner --> Time["Timer + Multi-Thread Contention"]
    Runner --> Alloc["AllocProfiler (Count / Bytes)"]
    Time --> Tree["Compact Terminal Tree Output"]
    Alloc --> Tree
    Sharbh["Sharbh / srx-bench (Optional Alloc Interop)"] --> Runner
```

---

## Release Notes and Feature Evolution

* **`v0.1.21` (`2025-04-10`, `main` `55ec68e315` `2026-07-19`, `1,496` stars, `Apache-2.0` / `MIT`):** Latest tagged release in the `0.1.x` line following `v0.1.20`, `v0.1.19`, `v0.1.18`, and `v0.1.17`.
* **Ongoing `main` activity:** Commits continued through `2026-07-19` on Edition 2021 (`rust-version = "1.80.0"`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `#[divan::bench(...)]` macro attributes, `divan::main()`, feature flags (`wrap_help`, `help`, `dyn_thread_local`), and `cargo bench` CLI filters.
* **Trust scope:** Executes native benchmark code and optional global allocator wrappers (`AllocProfiler`); keep strictly inside trusted `[dev-dependencies]` targets.
* **Keybindings:** None; non-interactive terminal tree output.

---

## Developer Workflow Analysis

1. **Attach as dev-dependency:** Add `divan = "0.1.21"` strictly under `[dev-dependencies]` with `harness = false`.
2. **Track allocations:** Enable `AllocProfiler` when auditing parser, terminal grid, or CRDT heap churn.
3. **Sweep thread contention:** Parameterize `threads = [1, 2, 4, 8]` to inspect mutex scaling.
4. **Opt out on TLS conflicts:** Enable `dyn_thread_local` on x86_64 macOS if another library claims TLS key 11.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,496` stars, `47` forks, `56` open issues, and `6` open PRs on `nvzqz/divan` (`Apache-2.0` and `MIT`).
* **Compile-time speedup vs. `criterion.rs`:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (`[dev-dependencies]` bench harness only).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `nvzqz/divan`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **x86_64 macOS TLS key 11 assumption:** Static TLS optimization relies on a reserved ABI slot; conflicts require opting into `dyn_thread_local`.
* **Pre-1.0 baseline gap:** Still lacks built-in saved historical baseline diffing and HTML charts found in `criterion.rs`.

---

## Architectural Trade-offs and Limitations

* **Minimal dep tree vs. historical plots:** Compiles fast with `regex-lite` and zero plotting crates, yet provides no built-in SVG/HTML charts or saved regression files.
* **Allocation profiling convenience vs. global allocator hook:** Measures alloc churn directly inside `cargo bench`, though global allocator wrapping must remain strictly in bench binaries.
* **Pre-1.0 stability (`v0.1.21`):** Compact and active, yet API evolution stays less frozen than `criterion.rs`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `1,496` stars, `0` GHSAs. | Pre-1.0 API, no saved baseline diffs. |
| Tiny deps, `AllocProfiler`, thread sweeps. | macOS TLS key 11 quirk; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Ideal companion for `srxd` alloc/RSS audits. | Competes with entrenched `criterion.rs`. |
| Fast iteration loop during perf tuning. | Low contributor bus factor (`47` forks). |

* **Strategic takeaway:** Keep **`divan`** strictly as an optional `[dev-dependencies]` **`Interop`** tool focused on fast allocation and multi-threaded contention benchmarks.

---

## Competitive Positioning and TCO

| Dimension | divan (`v0.1.21`) | criterion.rs (`0.7.0`) | cargo-bloat (`v0.12.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Rust (`edition = "2018"`) | Pure Rust |
| Primary role | Macro + alloc micro-bench | Statistical micro-bench | Binary size attribution | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; lower compile-time compute cost than `criterion.rs`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Measures heap allocation counts and bytes per hot-path call across parser and runtime upgrades.
* **SRE / operator:** Evaluates multi-threaded lock contention before increasing daemon worker concurrency.
* **Developer:** Writes readable `#[divan::bench]` functions with fast edit-compile-bench turnaround.
* **Switching costs and lock-in:** Low — standalone `benches/*.rs` targets migrate easily; migration friction stays minor, and churn triggers include needing saved CI baseline comparisons or HTML reports from `criterion.rs`.

---

## STRIDE Threat Model

| Category | Risk in divan (`v0.1.21`) | Mitigation in Sharbh (`srx` / Bench Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Unpinned proc-macro crate in `benches/` | Pin exact version in `Cargo.lock` |
| **Tampering** | Global `AllocProfiler` accidentally compiled in prod | Restrict `divan` strictly to `[dev-dependencies]` |
| **Repudiation** | Terminal-only output lacks saved history | Archive stdout logs alongside commit SHA |
| **Information Disclosure** | Bench fixtures read ambient host env vars | Run `cargo bench` inside secret-free runner |
| **Denial of Service** | Heavy multi-thread sweep starves shared host | Cap thread lists and benchmark sample duration |
| **Elevation of Privilege** | Unsafe TLS key 11 conflict on x86_64 macOS | Enable `dyn_thread_local` when needed |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TLS key 11 conflict on x86_64 macOS | Medium | Low | Crash in bench binary | Panic / SIGSEGV | Enable `dyn_thread_local` feature |
| No built-in baseline diff in CI | Low | Medium | Manual log comparison | Workflow review | Pair with `criterion.rs` for baselines |
| Proc-macro error on complex generics | Low | Low | Bench compile failure | Compiler error | Simplify bench signature or helper |
| Missing `SECURITY.md` disclosure | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Performance-focused Rust engineers tracking allocations, threads, and rapid local benches. |
| **Positioning & Messaging** | Statistically comfy Rust benchmarking with `AllocProfiler` and clean macro syntax. |
| **Distribution & Acquisition Channels** | Distributed via `nvzqz/divan` (`1,496` stars), crates.io, and `nikolaivazquez.com`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); authored by Nikolai Vazquez (`nvzqz`). |
| **Sales Motion & Adoption Loop** | Minimal boilerplate and instant alloc stats drive viral sharing in Rust perf threads. |
| **Ecosystem, Partnerships & Moats** | Clean `#[divan::bench]` ergonomics, `AllocProfiler`, and tiny `regex-lite` dep graph. |
| **Retention, Expansion & Risks** | Strong local DX; smaller maintainer base and pre-1.0 scope limit enterprise reach. |

### Sharbh Counter-GTM Playbook

* **Zero runtime overhead:** Keep `divan` strictly inside `[dev-dependencies]`; never link `AllocProfiler` in production binaries.
* **Complementary pairing:** Use `divan` for heap-churn and contention checks alongside `criterion.rs` for saved baseline charts.
* **TLS portability:** Document `dyn_thread_local` fallback for x86_64 macOS bench targets.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes divan Effective Today

* Crisp **`Apache-2.0`** and **`MIT`** Rust benchmarking crate (`1,496` stars, `47` forks, `v0.1.21`) on Edition 2021 (`rust-version = "1.80.0"`), combining `divan-macros`, `AllocProfiler`, multi-thread contention sweeps, `regex-lite 0.1`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Optional alloc/contention `Interop`:** Audits heap churn on Sharbh's tight `<= 180 MiB` PSS budget with minimal compile-time drag.
* **Clear lane split:** Pairs `divan` with `criterion.rs` (saved baselines) and `flamegraph` (CPU stacks).
* **Safe macOS posture:** Uses `dyn_thread_local` wherever static TLS key 11 conflicts could arise.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying on undocumented reserved OS TLS keys without an explicit opt-out policy.
* Promoting pre-1.0 terminal-only tools as sole long-term CI regression stores.
* Missing root `SECURITY.md` disclosure policy in widely used benchmark tooling.

---

## Primary Sources

* [nvzqz/divan Repository (Apache-2.0 / MIT)](https://github.com/nvzqz/divan)
* [divan `v0.1.21` Tag](https://github.com/nvzqz/divan/releases/tag/v0.1.21)
* [divan Introduction](https://nikolaivazquez.com/blog/divan/)

---

## Cross-References

* [criterion.rs Dossier](../criterion/README.md)
* [cargo-bloat Dossier](../cargo-bloat/README.md)
* [flamegraph Dossier](../flamegraph/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
