# cxx

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [dtolnay/cxx](https://github.com/dtolnay/cxx) ([cxx.rs](https://cxx.rs))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.88"`) + **C++11/14/17/20** safe bidirectional FFI bridge (`cxxbridge-macro`, `cxx-build`, `cxx-gen`, `cxxbridge-cmd`, `foldhash 0.2`, `cc 1.0.101`, Bazel/Buck)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cxx** (`dtolnay/cxx`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `dtolnay/cxx` | SPDX `Apache-2.0` | release `1.0.206` | stars `6977` | pushed `2026-12-31` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Ships `cxxbridge` (`cxxbridge-cmd`) code generator for non-Cargo build systems (Bazel, Buck, CMake). |
| **TUI** | None | Non-interactive macro, build-script library, and CLI generator only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site hosted at `cxx.rs` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `6,977` stars, `444` forks, `203` open issues, and `38` open PRs on `dtolnay/cxx` (`master` branch, HEAD `b30dd11920` committed and pushed `2026-12-31`, Bazel `rules_rust 0.76.3`).
* **Verified releases:** Latest **`1.0.206`** (`2026-12-10`), after `1.0.205` (`2026-10-11`), `1.0.204` (`2026-10-10`), and `1.0.203` (`2026-10-08`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Compile-time safe Rust/C++ bridge (`#[cxx::bridge]`):** Validates shared structs, enums, `UniquePtr`, `SharedPtr`, `CxxString`, and `CxxVector` signatures on BOTH the Rust and C++ sides via static analysis.
* **No `libclang` required:** Parses explicit declarative bridge modules (`syntax/`, `macro/`) directly in pure Rust, avoiding `bindgen`'s LLVM/Clang host dependency.
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.88"`):** Maintained by David Tolnay with `0` active GHSAs and active `2026-12-31` commits.
* **Dual-permissive license (`LICENSE-APACHE`, `LICENSE-MIT`):** Cleanly matches Sharbh's Cargo license allowlist (`AGENTS.md` Section 1).
* **Multi-build-system support (`Cargo`, `Bazel`, `Buck`):** Ships `MODULE.bazel`, `MODULE.bazel.lock`, `BUCK`, `reindeer.toml`, and `cxxbridge-cmd` for enterprise monorepos (used in Chromium and Android).
* **Selectable C++ standards:** Supports `c++14`, `c++17`, and `c++20` feature flags on top of the default `c++11` target (`cxxbridge-flags`).
* **Embedded `no_std` / `alloc` support:** Disables `std` cleanly for bare-metal or kernel environments (`foldhash 0.2`, `default-features = false`).
* **Lockfile version-skew protection:** Uses `cfg(any())` dummy build-dep constraints pinning `cxx-build` and `cxxbridge-cmd` to exact `=1.0.206` parity.
* **Strict compile-fail testing (`trybuild 1.0.125`):** Proves unsafe or mismatched bridge definitions fail compilation cleanly during `cargo test`.
* **Tiny runtime footprint:** Links only thin `cxxbridge1` glue (`link-cplusplus 1.0.11`, `cc 1.0.101`) with zero garbage collector or serialization overhead.
* **Why Sharbh uses it as Interop:** Track A Sharbh stays pure Rust; **`cxx`** serves strictly as an optional **`Interop`** bridge for rare C++ SDK targets (e.g., native desktop/engine ecosystems).

```mermaid
flowchart LR
    Bridge["#[cxx::bridge] mod ffi"] --> Gen["cxxbridge-macro + cxx-gen (1.0.206)"]
    Gen --> RS["Checked Rust FFI Module"]
    Gen --> CPP["Generated C++ Header/Source (C++11..20)"]
    RS --> Link["Static Link (cc 1.0.101 / Bazel / Buck)"]
    CPP --> Link
    Sharbh["Sharbh / Optional C++ Interop"] --> Bridge
```

---

## Release Notes and Feature Evolution

* **`1.0.206` (`2026-12-10`, `master` `b30dd11920` `2026-12-31`, `6,977` stars, `Apache-2.0` / `MIT`):** Steady `1.0.x` maturity series with Bazel `rules_rust 0.76.3` updates on `master`.
* **Late-2026 cadence:** Followed `1.0.205` (`2026-10-11`), `1.0.204` (`2026-10-10`), and `1.0.203` (`2026-10-08`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `#[cxx::bridge]` attributes, Cargo features (`std`, `alloc`, `c++14`, `c++17`, `c++20`), `cxx_build::bridge()`, and `cxxbridge` CLI flags.
* **Trust scope:** Build-time codegen + native C++ compilation (`cc 1.0.101`); generated boundary catches signature mismatches, though internal C++ logic remains memory-unsafe.
* **Keybindings:** Non-interactive library and CLI generator only.

---

## Developer Workflow Analysis

1. **Prefer `cxx` over `bindgen` for owned C++ APIs:** Model explicit ownership (`UniquePtr`, `SharedPtr`, `Result`) across the bridge instead of raw pointers.
2. **Pin `cxx` / `cxx-build` / `cxxbridge-cmd` together:** Keep exact patch equality (`=1.0.206`) across Cargo and external Bazel/Buck builds.
3. **Select explicit C++ standard:** Enable `c++17` or `c++20` deliberately to match target SDK headers.
4. **Keep Track A pure Rust:** Do not add C++ toolchains to core `srxd`; isolate any `cxx` bridge strictly to optional `Interop` adapters.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `6,977` stars, `444` forks, `203` open issues, and `38` open PRs on `dtolnay/cxx` (`Apache-2.0` and `MIT`).
* **FFI call overhead & compile time:** `Unmeasured` inside the Sharbh benchmark harness.
* **Ecosystem maturity:** `206` patch releases on the `1.0.x` line (`cxx.rs`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Boundary safety, not C++ memory safety:** `cxx` prevents signature/lifetime mismatches across the seam, yet bugs inside the C++ implementation remain exploitable.
* **Narrower type subset than C++:** Deliberately omits arbitrary templates, overloaded methods, and inheritance hierarchies (forcing thin C++ shims).
* **Requires C++ compiler toolchain:** Still needs `clang++`/`g++`/MSVC during compilation whenever enabled.

---

## Architectural Trade-offs and Limitations

* **Static cross-language safety vs. manual bridge declarations:** Gives much stronger soundness than raw `bindgen`, at the cost of declaring bridge signatures explicitly.
* **Zero `libclang` dependency vs. C++ compiler prerequisite:** Easier setup than `bindgen`, though still introduces C++ compilation into pure-Rust CI.
* **Mature `1.0.206` stability:** High confidence for enterprise Rust-C++ migrations (`cxx.rs`, Chromium/Android Bazel/Buck configs).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `6,977` stars, `0` GHSAs. | Still requires C++ compiler; C++ side unsafe. |
| No `libclang`, `no_std`, Bazel/Buck, `trybuild`. | No root `SECURITY.md`; omits templates/overloads. |

| Opportunities | Threats |
| :--- | :--- |
| Safe seam for optional C++ engine/OS SDKs. | Pure-Rust rewrites eliminate FFI need entirely. |
| Lockfile skew pattern (`=1.0.206`) for Sharbh. | ABI mismatch if `cxxbridge` & `cxx` drift. |

* **Strategic takeaway:** Keep **`cxx`** strictly as an optional **`Interop`** bridge for C++ target ecosystems while keeping core Sharbh pure Rust.

---

## Competitive Positioning and TCO

| Dimension | cxx (`1.0.206`) | bindgen (`v0.73.2`) | wit-bindgen (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`BSD-3-Clause`** | **`Apache-2.0 WITH LLVM-exception`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust + C++ | Rust (`libclang`) | Rust (`resolver = "3"`) | Pure Rust |
| Primary role | Safe Rust/C++ bridge | C/C++ header FFI gen | WIT Wasm Component gen | Local-first ADE |
| Open issues / PRs | `203` / `38` | `656` / `107` | `178` / `30` | N/A |

* **Operational TCO:** `$0` dual-permissive license; lowers FFI defect cost significantly when integrating existing C++ libraries.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer:** Writes safe, idiomatic Rust/C++ interop shims without manually matching raw `extern "C"` pointer layouts.
* **Platform engineer:** Integrates `cxxbridge` seamlessly across Cargo, Bazel, and Buck monorepo builds.
* **Security engineer:** Eliminates cross-language signature drift via compile-time dual-side checks and `trybuild` tests.
* **SRE / operator:** Locks exact `cxx` and `cxxbridge-cmd` versions (`=1.0.206`) to prevent silent build-system skew.
* **Switching costs and lock-in:** Moderate — bridge modules couple cleanly to `cxx` types (`UniquePtr`, `CxxVector`), yet replacing a bridge takes only scoped shim edits; churn triggers include heavy C++ template hierarchies or pure-Rust rewrites.

---

## STRIDE Threat Model

| Category | Risk in cxx (`1.0.206`) | Mitigation in Sharbh (`srx` / FFI Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Mismatched `cxx`/`cxxbridge` ABI versions | Pin exact equality (`=1.0.206`) in lockfile |
| **Tampering** | Unsafe C++ side corrupts shared heap | Keep Track A pure Rust; isolate C++ plugins |
| **Repudiation** | Unaudited C++ shim masks behavior | Require explicit `#[cxx::bridge]` review |
| **Information Disclosure** | C++ OOB read leaks Rust memory | Enforce fuzzing + `ASan` on optional C++ tests |
| **Denial of Service** | Uncaught C++ exception crosses seam | Translate errors explicitly via `cxx` `Result` |
| **Elevation of Privilege** | Memory bug inside native C++ SDK | Sandbox optional external C++ targets |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| C++ compiler absent in build host | Low | Medium | Failed optional build | `cc` crate error | Keep Track A pure Rust |
| `cxx` / `cxxbridge-cmd` version skew | Medium | Low | Link/ABI compile error | `cfg(any())` pin check | Align exact `=1.0.x` tag |
| Memory bug inside C++ dependency | High | Medium | Crash / exploit in adapter | `ASan` / fuzzing | Isolate or rewrite in pure Rust |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track `dtolnay/cxx` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Large Rust + C++ codebases (browsers, OSes, ML runtimes, game engines, robotics). |
| **Positioning & Messaging** | Safe, zero-overhead bidirectional interop between Rust and C++. |
| **Distribution & Acquisition Channels** | Distributed via `dtolnay/cxx` (`6,977` stars), `cxx.rs`, crates.io (`1.0.206`), Bazel BCR, and Buck. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); maintained by David Tolnay. |
| **Sales Motion & Adoption Loop** | Adopted widely across Google/Android/Chromium/Meta for incremental Rust adoption. |
| **Ecosystem, Partnerships & Moats** | Industry-leading dual-side static analysis, `no_std`, and `206` patch releases. |
| **Retention, Expansion & Risks** | Dominant standard for Rust/C++ interop; complementary to `bindgen` and `autocxx`. |

### Sharbh Counter-GTM Playbook

* **Zero C++ in core ADE:** Use pure-Rust crates across Track A; reserve `cxx` exclusively for optional `Interop` targets.
* **Borrow exact-pin pattern:** Mirror `dtolnay/cxx`'s `cfg(any())` lockfile skew guard across multi-crate Sharbh codegen seams.
* **Keep `trybuild` coverage:** Snapshot negative invariants showing invalid cross-boundary calls fail compilation.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cxx Effective Today

* Gold-standard dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust/C++ bridge (`6,977` stars, `1.0.206`, `0` GHSAs) with `edition = "2024"`, `no_std`, `trybuild`, Bazel/Buck support, and live `2026-12-31` commits.

### 2. How Sharbh Outperforms or Uses It

* **Optional C++ `Interop`:** Preferred over raw `bindgen` whenever an external C++ SDK must be bridged safely.
* **Pure-Rust Track A core:** Eliminates C++ memory-unsafety and C++ compiler requirements across Sharbh's primary runtime.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Requiring a C++ compiler toolchain for routine pure-Rust builds.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [dtolnay/cxx Repository (Apache-2.0 / MIT)](https://github.com/dtolnay/cxx)
* [cxx Official Book (`cxx.rs`)](https://cxx.rs)
* [cxx `1.0.206` Release Notes](https://github.com/dtolnay/cxx/releases/tag/1.0.206)

---

## Cross-References

* [bindgen Dossier](../bindgen/README.md)
* [trybuild Dossier](../trybuild/README.md)
* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)