# cargo-careful

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [RalfJung/cargo-careful](https://github.com/RalfJung/cargo-careful)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2021"`) minimal 5-dependency UB/debug-check runner (`rustc-build-sysroot 0.5.13`, `anyhow 1.0.65`, `directories 6`, `rustc_version 0.4`, `serde_json 1.0.87`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-careful** (`RalfJung/cargo-careful`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `RalfJung/cargo-careful` | SPDX `Apache-2.0` | release `v0.4.10` | stars `512` | pushed `2026-10-02` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo careful` subcommand (`setup`, `test`, `run`, `build`) wrapping nightly `rustc` with extra runtime checks. |
| **TUI** | None | Non-interactive terminal output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation lives in `README.md` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `512` stars, `20` forks, `5` open issues, and `1` open PR on `RalfJung/cargo-careful` (`master` branch, HEAD `133ff58b13` committed and pushed `2026-10-02`, `#57` proc-macro support).
* **Verified releases:** Latest **`v0.4.10`** (`2026-04-01`), after `v0.4.9` (`2025-12-01`), `v0.4.8` (`2025-06-28`), and `v0.4.7` (`2025-06-12`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Extra-checked standard library (`rustc-build-sysroot 0.5.13`):** Rebuilds `core`, `alloc`, and `std` locally with debug assertions and UB preconditions enabled instead of relying on prebuilt release sysroots.
* **Native execution speed:** Runs compiled Rust binaries at near-normal native speed — far faster than interpreted `miri`, making it practical for full integration and FFI tests.
* **Complement to `miri` and `loom`:** Authored by Ralf Jung (`miri` co-lead); catches real-world unsafe preconditions, alignment bugs, and invalid enum/pointer states inside `std` when `miri` cannot execute external C/OS calls.
* **Tiny 5-dependency footprint (`Cargo.toml`):** Depends only on `anyhow 1.0.65`, `directories 6`, `rustc_version 0.4`, `rustc-build-sysroot 0.5.13`, and `serde_json 1.0.87`.
* **Proc-macro support (`#57`, `2026-10-02`):** Fixed handling for workspace builds containing proc-macro crates on `master`.
* **Zero-copy drop-in test flags:** Forwards normal arguments via `cargo careful test` and `cargo careful run`, keeping CI configuration tiny.
* **Cached custom sysroot (`directories 6`):** Stores rebuilt sysroot artifacts inside user cache directories to avoid rebuilding `std` on every invocation.
* **Release-mode UB checks:** Surfaces unsafe mistakes triggered under optimization (`--release`) where default `std` disables `debug_assert!`.
* **Zero runtime linkage:** Developer/CI verification tool only; never shipped inside Sharbh binaries.
* **Nightly toolchain prerequisite:** Requires nightly `rustc` and the `rust-src` component for sysroot compilation.
* **Why Sharbh uses it as Interop:** Sharbh runs `miri` on pure-Rust leaf crates and pairs it with **`cargo-careful`** as an optional CI **`Interop`** check for OS-facing tests.

```mermaid
flowchart LR
    Src["Rust Crate + rust-src (Nightly)"] --> Sys["rustc-build-sysroot 0.5.13 (Checked std)"]
    Sys --> Run["cargo careful test / run (v0.4.10)"]
    Run --> Catch["Debug Assertions + UB Preconditions (Native Speed)"]
    Catch --> CI["Sharbh Nightly Safety CI Gate"]
    Sharbh["Sharbh / srx-verify (UB Check Interop)"] --> Run
```

---

## Release Notes and Feature Evolution

* **`v0.4.10` (`2026-04-01`, `master` `133ff58b13` `2026-10-02`, `512` stars, `Apache-2.0` / `MIT`):** Steady maintenance release, followed on `master` by `#57` proc-macro support (`2026-10-02`).
* **2025 cadence:** Followed `v0.4.9` (`2025-12-01`), `v0.4.8` (`2025-06-28`), and `v0.4.7` (`2025-06-12`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Cached sysroot path managed via `directories 6`, `CARGO_CAREFUL_EXTRA_RUSTFLAGS` env tweaks, and standard `cargo` test/run flags.
* **Trust scope:** Executes tests natively on the host (unlike sandboxed `miri`); run only on audited codebases inside standard CI isolation.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Install `rust-src` on nightly:** Provision a pinned nightly toolchain with `rust-src` strictly inside the nightly safety CI lane.
2. **Run on unsafe/FFI crates:** Execute `cargo careful test` across `srx-sandbox-sys` and PTY/OS crates where `miri` cannot call host syscalls.
3. **Combine with `miri` and `loom`:** Use `miri` for pure-Rust UB, `loom` for concurrency permutations, and `cargo-careful` for fast native `std` precondition checks.
4. **Watch `--release` behavior:** Test release profiles (`--release`) to catch UB checks suppressed by default `std` builds.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `512` stars, `20` forks, `5` open issues, and `1` open PR on `RalfJung/cargo-careful` (`Apache-2.0` and `MIT`).
* **Sysroot rebuild time & test overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **Dependency count:** Exactly `5` runtime crates.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Nightly-only dependency:** Cannot run on stable `rustc` without rebuilding `std` via `rust-src` on nightly.
* **Not a full UB detector:** Only triggers explicit assertions/preconditions compiled into `std` and `rustc` — does not replace `miri` or sanitizers (`ASan`/`MSan`).
* **Disk cache footprint:** Rebuilding custom sysroots per nightly version consumes local cache storage if unpruned.

---

## Architectural Trade-offs and Limitations

* **Near-native speed vs. incomplete UB coverage:** Executes real OS/FFI tests fast, yet misses subtle aliasing violations that `miri` detects.
* **Minimal 5-dep wrapper vs. custom sanitizer flags:** Keeps tool surface tiny and auditable, though advanced sanitizer setups still need explicit `RUSTFLAGS`.
* **Nightly `rust-src` coupling:** Requires periodic nightly pinning across CI runners.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `0` GHSAs, 5 deps. | Nightly `rust-src` required; no root `SECURITY.md`. |
| Native speed; catches `std` UB on real syscalls. | Not as exhaustive as `miri` or `ASan`. |

| Opportunities | Threats |
| :--- | :--- |
| Bridges `miri` blind spots on OS/PTY crates. | Disk growth from stale cached sysroots. |
| Proc-macro fix (`#57`) improves workspace CI. | Future built-in Cargo checked-`std` feature. |

* **Strategic takeaway:** Keep **`cargo-careful`** as an optional nightly CI **`Interop`** safety lane complementing `miri`, `loom`, and `cargo-fuzz`.

---

## Competitive Positioning and TCO

| Dimension | cargo-careful (`v0.4.10`) | cargo-show-asm (`0.2.65`) | cargo-minimal-versions (`v0.1.40`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Checked-`std` native runner | Assembly/IR inspector | Minimal-version resolver tester | Local-first ADE |
| Runtime deps | `5` crates | `10`+ (plus optional `disasm`) | `7` crates | N/A |

* **Operational TCO:** `$0` dual-permissive license; tiny 5-crate footprint and fast runtime shorten feedback loops on unsafe Rust code.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Systems engineer:** Runs real integration tests against a checked `std` sysroot to catch invalid slice, UTF-8, or pointer preconditions.
* **CI maintainer:** Adds one nightly command catching `std` assertion bugs that `miri` skips due to FFI/syscall limits.
* **Unsafe code reviewer:** Verifies release-optimized code paths (`--release`) retain runtime precondition assertions.
* **Switching costs and lock-in:** Negligible — zero changes to `Cargo.toml` or source code; churn triggers include nightly `rust-src` breakage or native Cargo checked-`std` support.

---

## STRIDE Threat Model

| Category | Risk in cargo-careful (`v0.4.10`) | Mitigation in Sharbh (`srx` / Nightly CI) |
| :--- | :--- | :--- |
| **Spoofing** | Altered cached sysroot skews test results | Rebuild inside clean ephemeral CI caches |
| **Tampering** | Unaudited `build.rs` runs during sysroot/test | Run strictly on reviewed PRs in sandboxed CI |
| **Repudiation** | Missing nightly date hides false negatives | Pin exact nightly date + `v0.4.10` |
| **Information Disclosure** | None (purely local test runner) | Keep test fixtures secret-free |
| **Denial of Service** | Repeated sysroot builds fill disk cache | Cache per nightly tag and prune old sysroots |
| **Elevation of Privilege** | Native test execution runs arbitrary host code | Isolate CI runners cleanly (unlike `miri`) |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Missing `rust-src` component | Low | Medium | CI step fails immediately | Preflight `rustup` check | Add `rust-src` to pinned nightly |
| Proc-macro workspace failure | Low | Low | Broken test invocation | Build error | Track `master` (`#57` fix) |
| Stale sysroot fills runner disk | Low | Medium | Out-of-space CI error | Disk quota alert | Prune cached sysroots regularly |
| False sense of complete UB safety | Medium | Low | Missed aliasing UB | Safety review | Pair with `miri`, `loom`, and fuzzing |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Unsafe Rust library authors, OS/FFI maintainers, and safety-critical teams. |
| **Positioning & Messaging** | Zero-setup checked standard library execution at native speed by the `miri` co-lead. |
| **Distribution & Acquisition Channels** | Distributed via `RalfJung/cargo-careful` (`512` stars) and crates.io (`v0.4.10`). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Adopted naturally alongside `miri` when FFI/syscalls block interpreted execution. |
| **Ecosystem, Partnerships & Moats** | Built directly on `rustc-build-sysroot` with authoritative Rust UB stewardship. |
| **Retention, Expansion & Risks** | Niche yet durable safety utility; future native Cargo checked-`std` flags may absorb it. |

### Sharbh Counter-GTM Playbook

* **Layered safety matrix:** Combine `miri` (pure Rust UB), `loom` (concurrency), `cargo-careful` (native checked `std`), and `proptest` in CI.
* **Prune sysroot caches:** Clean stale nightly sysroots automatically so disk-bounded runners stay lean.
* **Pin nightly dates:** Record exact nightly snapshots alongside `cargo-careful` CI receipts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-careful Effective Today

* Tiny 5-dependency dual-permissive (**`Apache-2.0`** and **`MIT`**) tool (`512` stars, `v0.4.10`, `0` GHSAs) from Ralf Jung that compiles a checked `std` sysroot via `rustc-build-sysroot 0.5.13` and runs OS/FFI tests at native speed.

### 2. How Sharbh Outperforms or Uses It

* **Nightly safety CI `Interop`:** Exercises unsafe OS/sandbox crates (`srx-sandbox-sys`) where `miri` cannot run host syscalls.
* **Layered verification:** Never relies on `cargo-careful` alone; pairs it with `miri`, `loom`, and Cedar policy checks.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Nightly-only execution limits on stable CI pipelines.
* Missing root `SECURITY.md` disclosure file and unbounded local sysroot cache growth.

---

## Primary Sources

* [RalfJung/cargo-careful Repository (Apache-2.0 / MIT)](https://github.com/RalfJung/cargo-careful)
* [cargo-careful `v0.4.10` Release Notes](https://github.com/RalfJung/cargo-careful/releases/tag/v0.4.10)
* [cargo-careful `Cargo.toml`](https://github.com/RalfJung/cargo-careful/blob/master/Cargo.toml)

---

## Cross-References

* [miri Dossier](../miri/README.md)
* [loom Dossier](../loom/README.md)
* [cargo-show-asm Dossier](../cargo-show-asm/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)