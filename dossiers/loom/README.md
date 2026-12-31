# loom

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [tokio-rs/loom](https://github.com/tokio-rs/loom)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `rust-version = "1.73"`) concurrency permutation model checker (`generator 0.8.1`, `scoped-tls 1.0.0`, `tracing 0.1.27`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **loom** (`tokio-rs/loom`, alias `carllerche/loom`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `tokio-rs/loom` | SPDX `MIT` | release `v0.7.3` | stars `2927` | pushed `2026-11-30` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Executes inside `cargo test --cfg loom` with `LOOM_*` environment controls. |
| **TUI** | None | Non-interactive test runner and `tracing` logs only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,927` stars, `169` forks, `142` open issues, and `43` open PRs on `tokio-rs/loom` (`master` branch, HEAD `d450c264e1` committed and pushed `2026-11-30`; alias `carllerche/loom`).
* **Verified releases:** Latest **`v0.7.3`** (`2026-11-08`, bumps MSRV to `1.73` `#364`), after `v0.7.2`, `v0.7.1`, and `v0.7.0` (`explore()`, `stop_exploring()`, `skip_branch()` `#323`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **CDSChecker-style permutation exploration:** Systematically interleaves thread schedules and weak C11/Rust memory-model atomic outcomes to uncover rare data races and lost wakeups.
* **Drop-in sync primitive shims (`#[cfg(loom)]`):** Replaces `std::sync`, `std::thread`, and `std::sync::atomic` behind conditional imports during model-checking runs.
* **State-space pruning APIs (`explore()`, `stop_exploring()`, `skip_branch()`, `#323`):** Lets tests skip expensive setup phases so combinatorial budgets target critical lock-free sections.
* **Generator-backed coroutine scheduler (`generator 0.8.1`, `scoped-tls 1.0.0`):** Switches simulated threads deterministically on one OS thread without kernel scheduling randomness.
* **Checkpoint replay (`checkpoint` feature, `serde 1.0.113`, `serde_json 1.0.33`, `LOOM_CHECKPOINT_FILE`):** Saves exploration progress and replays exact failing thread interleavings deterministically.
* **Diagnostic tracing (`tracing 0.1.27`, `tracing-subscriber 0.3.8`, `LOOM_LOG`):** Prints exact atomic operation sequences leading to an assertion failure.
* **Bounded preemption budgets (`LOOM_MAX_PREEMPTIONS`):** Caps context-switch counts so tests finish reliably inside CI time windows.
* **Optional async support (`futures` feature, `futures-util 0.3.0` dev-dep):** Models task polling and waker races in async state machines.
* **Broad Rust compatibility (`edition = "2021"`, `rust-version = "1.73"`, `#364`):** Stays comfortably below Sharbh's rolling `1.92.0+` MSRV baseline.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `tokio-rs/loom`.
* **Why Sharbh uses it as Interop:** **`loom`** runs strictly as an optional `[dev-dependencies]` concurrency-verification **`Interop`** harness over lock-free crates, with zero runtime dependency.

```mermaid
flowchart LR
    Code["Lock-Free Rust Primitive (#[cfg(loom)])"] --> Model["loom 0.7.3 Permutation Engine"]
    Model --> Gen["generator 0.8.1 Single-Thread Scheduler"]
    Gen --> Check["Assertion / Lost-Wakeup / Race Check"]
    Check --> Trace["LOOM_CHECKPOINT_FILE + tracing Replay"]
    Sharbh["Sharbh / srx-verify (Concurrency Interop)"] --> Model
```

---

## Release Notes and Feature Evolution

* **`v0.7.3` (`2026-11-08`, `master` `d450c264e1` `2026-11-30`, `2,927` stars, `MIT`):** Bumped MSRV to `1.73` (`#364`).
* **Targeted exploration history:** Followed `v0.7.2`, `v0.7.1`, and `v0.7.0` (`explore()`, `stop_exploring()`, `skip_branch()` `#323`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `cfg(loom)` target flags, environment variables (`LOOM_MAX_PREEMPTIONS`, `LOOM_CHECKPOINT_FILE`, `LOOM_LOG`, `LOOM_MAX_BRANCHES`), and `loom::model::Builder` APIs.
* **Trust scope:** Executes simulated test suites under `[target.'cfg(loom)'.dependencies]`; never leak `loom` primitives into production release builds.
* **Keybindings:** None; non-interactive test harness.

---

## Developer Workflow Analysis

1. **Isolate behind `cfg(loom)`:** Wire `std` vs. `loom` sync aliases inside one small internal `sync.rs` shim module.
2. **Run release-mode checks:** Run `RUSTFLAGS="--cfg loom" cargo test --release` so permutation runs execute quickly.
3. **Prune setup phases:** Wrap initialization with `stop_exploring()` / `explore()` (`#323`) to focus search budgets.
4. **Combine with Miri and fuzzing:** Use `loom` for concurrency interleavings alongside `Miri` (UB/aliasing) and `proptest`/`cargo-fuzz`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,927` stars, `169` forks, `142` open issues, and `43` open PRs on `tokio-rs/loom` (`MIT`).
* **Exploration speed:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (dev/test-only harness).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `tokio-rs/loom`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Exponential state-space explosion:** Even tiny 3-thread tests can stall CI indefinitely without `LOOM_MAX_PREEMPTIONS` or `skip_branch()`.
* **Incomplete `std` API parity:** Not every modern Rust atomic/sync API (such as newer `LazyLock` or exotic fences) maps identically to `loom` shims.

---

## Architectural Trade-offs and Limitations

* **Exhaustive interleaving proof vs. test runtime:** Catches Heisenbugs missed by millions of stress runs, yet demands tiny minimized test harnesses.
* **Conditional `#[cfg(loom)]` shim vs. transparent runtime:** Keeps zero production overhead, at the cost of maintaining thin sync module indirection.
* **Atomic ordering model vs. UB detection:** Proves concurrency protocols sound, while `Miri` remains required for raw pointer aliasing and uninitialized memory checks.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `2,927` stars, `0` GHSAs, Tokio lineage. | Exponential state explosion on >2–3 threads. |
| Deterministic replay, `explore()`/`skip_branch()`. | `#[cfg(loom)]` shim friction; no `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Hardens `srxd` lock-free queues and schedulers. | High CI latency without preemption bounds. |
| Complements `Miri` and `proptest` cleanly. | Partial coverage of newest `std` sync types. |

* **Strategic takeaway:** Adopt **`loom`** strictly as a `[target.'cfg(loom)'.dependencies]` verification **`Interop`** lane for lock-free Sharbh primitives.

---

## Competitive Positioning and TCO

| Dimension | loom (`v0.7.3`) | Miri (`rustup`) | criterion.rs (`0.7.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (nightly) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Concurrency model check | UB / aliasing interpreter | Statistical micro-bench | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` `MIT` license; eliminates days of chasing flaky production concurrency deadlocks.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Verifies custom ring buffers, wakers, and atomic state machines before shipping daemon concurrency upgrades.
* **SRE / operator:** Gains confidence that rare weak-memory reorderings cannot cause silent hangs under ARM64 production load.
* **Developer:** Replays exact failing thread interleavings deterministically using `LOOM_CHECKPOINT_FILE` and `LOOM_LOG`.
* **Switching costs and lock-in:** Low — isolated behind `#[cfg(loom)]` shims; migration friction stays small, and churn triggers include slow state-space runs or moving complex protocols to `shuttle`/formal proofs.

---

## STRIDE Threat Model

| Category | Risk in loom (`v0.7.3`) | Mitigation in Sharbh (`srx` / Verify Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Redirected slug (`carllerche/loom`) | Pin `tokio-rs/loom` in `Cargo.lock` |
| **Tampering** | `#[cfg(loom)]` leaks into release build | Gate release builds against `loom` feature flags |
| **Repudiation** | Unrecorded failing interleaving seed | Archive `LOOM_CHECKPOINT_FILE` in CI artifacts |
| **Information Disclosure** | Checkpoints accidentally committed to Git | Gitignore checkpoint output paths |
| **Denial of Service** | Unbounded permutation search hangs CI | Set `LOOM_MAX_PREEMPTIONS` and job timeouts |
| **Elevation of Privilege** | False confidence ignoring UB outside atomics | Pair `loom` with `Miri` and `cargo-fuzz` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| State-space explosion stalls CI | Low | High | Timed-out verify job | Duration alert | Bound `LOOM_MAX_PREEMPTIONS` / `skip_branch()` |
| Missing shim for new `std` primitive | Low | Medium | `cfg(loom)` compile error | CI check | Keep lock-free cores small over basic atomics |
| Real UB missed (outside model) | High | Low | Memory corruption in prod | `Miri` / ASan | Pair `loom` with `Miri` on `unsafe` leaf crates |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor Tokio / GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust runtime, async executor, database, and lock-free library maintainers. |
| **Positioning & Messaging** | Definitive permutation testing library for concurrent Rust code (`tokio-rs`). |
| **Distribution & Acquisition Channels** | Distributed via `tokio-rs/loom` (`2,927` stars), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); maintained by the Tokio project. |
| **Sales Motion & Adoption Loop** | Proven inside `tokio`, `bytes`, and `crossbeam`-class crates for catching real bugs. |
| **Ecosystem, Partnerships & Moats** | Deep Tokio ecosystem credibility and deterministic checkpoint replay. |
| **Retention, Expansion & Risks** | Essential niche verifier; bounded mainly by exponential state-space scaling. |

### Sharbh Counter-GTM Playbook

* **Targeted leaf verification:** Apply `loom` strictly to small lock-free queues and wakers rather than full daemon graphs.
* **Layered assurance:** Pair `loom` (interleavings) with `Miri` (UB/Tree Borrows) and `proptest`/`cargo-fuzz`.
* **Alias hygiene:** Record `carllerche/loom` -> `tokio-rs/loom` inside `dossiers/sources.md`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes loom Effective Today

* Trusted **`MIT`** Rust concurrency model checker (`2,927` stars, `169` forks, `v0.7.3`) on Edition 2021 (`rust-version = "1.73"`, `#364`), offering `generator 0.8.1` scheduling, `explore()`/`skip_branch()` (`#323`), checkpoint replay, `tracing` diagnostics, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Dev-only concurrency `Interop`:** Proves subtle ARM64/weak-memory edge cases in Sharbh lock-free leaf crates with zero runtime cost.
* **Bounded CI hygiene:** Enforces `LOOM_MAX_PREEMPTIONS` caps and pairs `loom` with `Miri`.
* **Provenance clarity:** Tracks redirect alias `carllerche/loom` cleanly inside `dossiers/sources.md`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Allowing `cfg(loom)` test shims or generator runtimes into production release binaries.
* Running unbounded permutation sweeps without preemption caps and timeouts.
* Missing root `SECURITY.md` disclosure file in core Tokio verification tooling.

---

## Primary Sources

* [tokio-rs/loom Repository (MIT)](https://github.com/tokio-rs/loom)
* [loom `v0.7.3` Release Notes](https://github.com/tokio-rs/loom/releases/tag/v0.7.3)

---

## Cross-References

* [Miri Dossier](../miri/README.md)
* [proptest / cargo-fuzz Dossier](../proptest-cargo-fuzz/README.md)
* [criterion.rs Dossier](../criterion/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
