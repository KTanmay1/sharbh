# diplomat

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [rust-diplomat/diplomat](https://github.com/rust-diplomat/diplomat) | [rust-diplomat.github.io/diplomat](https://rust-diplomat.github.io/diplomat/)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** and **`MIT`** verified from root `LICENSE` and `Cargo.toml` (GitHub API reports `NOASSERTION`)
* **Language / Stack:** **Rust** (`edition = "2021"`, MSRV `1.88`, `resolver = "2"`) 7-crate FFI generator (`diplomat`, `diplomat_core`, `diplomat-runtime`, `diplomat-tool`) emitting C, C++, JS/TS, Dart, Kotlin, and Python (`nanobind`) bindings
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **diplomat** (`rust-diplomat/diplomat`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `rust-diplomat/diplomat` | SPDX `Apache-2.0` | release `v0.18.0` | stars `951` | pushed `2027-01-01` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `diplomat-tool` (`tool/`) generating multi-language FFI bindings from annotated Rust crates. |
| **TUI** | None | Non-interactive build tool and proc-macro crate set only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation book hosted at `rust-diplomat.github.io/diplomat/` only. |
| **Mobile** | Partial | Generates Dart and Kotlin bindings consumable by mobile applications; no mobile app itself. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `951` stars, `91` forks, and `166` open issues on `rust-diplomat/diplomat` (`main` branch, pushed `2027-01-01`).
* **Verified releases:** Latest **`v0.18.0`** (`2026-12-18`), after **`v0.17.0`** (`2026-10-20`), **`v0.16.1`** (`2026-08-20`), and **`v0.16.0`** (`2026-07-31`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` present; `LICENSE` verified directly as dual `Apache-2.0` and `MIT`.

---

## Core Concepts and Technical Mechanisms

* **Permissive multi-language FFI alternative:** Replaces **`MPL-2.0`** `cbindgen` and `uniffi-rs` with dual **`Apache-2.0`** and **`MIT`** licensing (`LICENSE` verified despite GitHub `NOASSERTION`).
* **Seven-member Rust workspace:** Organizes `core` (`diplomat_core 0.18.0`), `macro` (`diplomat 0.18.1`), `runtime` (`diplomat-runtime 0.16.3`), `tool` (`diplomat-tool 0.18.0`), `example`, `feature_tests`, and `book/preprocessor`.
* **Minimal proc-macro surface:** Annotates Rust FFI bridges directly in source code (`#[diplomat::bridge]`) rather than maintaining separate `.udl` files.
* **Stable runtime pin strategy:** `Cargo.toml` documents keeping `diplomat-runtime` pinned on `0.16` as long as feasible for downstream consumers.
* **Six-plus language targets:** Generates idiomatic bindings across C, C++, JavaScript/TypeScript, Dart, Kotlin, and Python (`nanobind`).
* **Split MSRV policy:** Applies `rust-version = "1.88"` to `diplomat-core`, `diplomat`, and `diplomat-runtime`, while `diplomat-tool` tracks current Rust without an MSRV floor.
* **Feature-test matrix (`feature_tests/`):** Exercises generated bindings continuously across language backends inside CI.
* **ICU4X production heritage:** Built and used by ICU4X to expose one pure-Rust internationalization core across many host languages.
* **Open `nanobind` safety bugs:** Tracks **`#1392`** (`2027-01-01`, strided NumPy arrays read as contiguous) and **`#1370`** (`2026-12-23`, Python callback exceptions causing exit segfault).
* **Why Sharbh uses it as Interop:** Sharbh prefers sandboxed `WASI 0.3` / `WIT` (`wit-bindgen`) for extensions, while **`diplomat`** serves as the leading permissive **`Interop`** option whenever external callers require direct C/C++/JS/Dart/Kotlin/Python bindings from Rust.

```mermaid
flowchart LR
    Rs["Rust Crate (diplomat 0.18.1 proc-macros)"] --> Core["diplomat_core 0.18.0 IR"]
    Core --> Tool["diplomat-tool 0.18.0 (Apache-2.0 / MIT)"]
    Tool --> Cpp["C / C++ Headers"]
    Tool --> Mob["Dart / Kotlin / JS / TS"]
    Tool --> Py["Python (nanobind)"]
    Sharbh["Sharbh / Optional External SDKs (Interop)"] --> Tool
```

---

## Release Notes and Feature Evolution

* **`v0.18.0` (`2026-12-18`, `Apache-2.0` and `MIT`):** Latest minor release advancing `diplomat 0.18.1`, `diplomat_core 0.18.0`, and `diplomat-tool 0.18.0` while keeping `diplomat-runtime 0.16.3`.
* **Two-month minor cadence:** Shipped `v0.16.0` (`2026-07-31`), `v0.16.1` (`2026-08-20`), `v0.17.0` (`2026-10-20`), and `v0.18.0` (`2026-12-18`).
* **Active commit velocity:** Pushed `2027-01-01` with `951` stars and `166` open issues.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration surface:** Inline Rust proc-macro attributes (`diplomat`) plus `diplomat-tool` CLI backend flags and `Makefile.toml` task config.
* **Trust scope:** Emits unsafe FFI glue compiled into host languages; backend bugs (like `nanobind` `#1392` and `#1370`) propagate straight into generated bindings.
* **Keybindings:** Non-interactive build tool and library crates only.

---

## Developer Workflow Analysis

1. **Isolate FFI module:** Wrap exported APIs inside a dedicated `ffi` crate annotated with `diplomat` macros.
2. **Run `diplomat-tool`:** Emit target bindings for C, C++, JS/TS, Dart, Kotlin, or Python inside CI.
3. **Verify backend invariants:** Test strided arrays, error propagation, and exception paths across every target backend (`#1392`, `#1370`).
4. **Pin `diplomat-runtime`:** Keep `diplomat-runtime 0.16.3` synchronized across generated bindings.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `951` stars, `91` forks, and `166` open issues on `rust-diplomat/diplomat` (`Apache-2.0` and `MIT`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **FFI call latency & binary overhead:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean formal advisory history verified `2027-01-02`.
* **Strided NumPy array bug (`#1392`, open `2027-01-01`):** Generated `nanobind` bindings read strided NumPy arrays as contiguous memory, causing silent data corruption.
* **Callback exception segfault (`#1370`, open `2026-12-23`):** Raising an exception inside a Python `nanobind` callback crashes at process exit.
* **Rapid pre-1.0 churn:** Three minor bumps (`0.16` -> `0.18`) inside five months require regenerating external bindings frequently.

---

## Architectural Trade-offs and Limitations

* **Permissive license vs. backend maturity:** Eliminates `MPL-2.0` blockers (`cbindgen`/`uniffi-rs`), yet newer backends (`nanobind`) still hit sharp edge cases (`#1392`, `#1370`).
* **Zero `.udl` file vs. annotated Rust crate:** Keeping contracts in Rust macros reduces drift, but requires compiling `diplomat_core` cleanly.
* **In-process FFI vs. Wasm isolation:** Direct FFI delivers low overhead but shares process memory with host runtimes.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dual **`Apache-2.0`**/`MIT` (`MPL-2.0`-free!). | `nanobind` memory/crash bugs (`#1392`, `#1370`). |
| `951` stars, active (`2027-01`), `6+` targets. | GitHub API `NOASSERTION`; rapid `0.16`->`0.18` churn. |

| Opportunities | Threats |
| :--- | :--- |
| Permissive drop-in vs. `uniffi-rs`/`cbindgen`. | `WASI 0.3` / `WIT` supersedes in-process FFI. |
| ICU4X backing proves real production scale. | `166` open issues stretch backend parity. |

* **Strategic takeaway:** Favor **`diplomat`** over `MPL-2.0` `cbindgen`/`uniffi-rs` strictly as an **`Interop`** generator when non-Wasm direct FFI is unavoidable; keep Sharbh plugins sandboxed on `WASI 0.3`.

---

## Competitive Positioning and TCO

| Dimension | diplomat (`v0.18.0`) | uniffi-rs (`v0.33.0`) | cbindgen (`0.29.4`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`MPL-2.0`** | **`MPL-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Disqualified`** | **`Disqualified`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust | Rust | Pure Rust |
| Primary role | Permissive multi-lang FFI | Mobile/script Rust FFI | Rust -> C headers | Local-first ADE |
| Published GHSAs | `0` | `1` (`2026`) | `0` | N/A |

* **Operational TCO:** `$0` dual-permissive license with zero copyleft legal overhead; minor regeneration work across bi-monthly minor releases.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Publishes one Rust library cleanly to C, C++, JS/TS, Dart, Kotlin, and Python without `MPL-2.0` obligations.
* **Security engineer:** Audits generated `nanobind`/C++ boundary code (`#1392`, `#1370`) and verifies root `LICENSE` despite `NOASSERTION`.
* **SRE / operator:** Tracks `diplomat-runtime 0.16.x` stability across external SDK builds.
* **Developer:** Writes annotated Rust FFI facades once instead of hand-coding six language wrappers.
* **Switching costs and lock-in:** Moderate — macro annotations live inside a thin FFI wrapper crate, keeping core Rust crates completely decoupled.

---

## STRIDE Threat Model

| Category | Risk in diplomat (`v0.18.0`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | GitHub `NOASSERTION` obscures license audit | Record verified root `LICENSE` in catalog |
| **Tampering** | Strided NumPy read corrupts data (`#1392`) | Validate contiguous layouts or avoid `nanobind` |
| **Repudiation** | Generated SDK drift vs. Rust crate version | Pin `diplomat-tool` + hash generated code |
| **Information Disclosure** | Out-of-bounds read on non-contiguous slice | Keep Sharbh core off direct in-process FFI |
| **Denial of Service** | Python callback exception segfaults (`#1370`) | Sandbox untrusted plugins inside `wasmtime` |
| **Elevation of Privilege** | Memory corruption in generated C/C++ glue | Test all emitted backends with ASan/UBSan |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `nanobind` misreads strided array (`#1392`) | High | Medium | Silent data corruption | NumPy stride test | Force contiguous copy before FFI call |
| Callback exception exit segfault (`#1370`) | High | Medium | Host process crash | Exception test | Catch exceptions inside Python wrapper |
| Bi-monthly breaking bump (`0.16`->`0.18`) | Low | High | Build break on upgrade | CI regeneration | Pin `diplomat-tool` + `runtime` together |
| Missing `SECURITY.md` delays report | Low | Low | Slower advisory routing | Repo check | Track `rust-diplomat/diplomat` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Permissive-only Rust library teams (ICU4X, cross-platform SDKs) rejecting `MPL-2.0`. |
| **Positioning & Messaging** | Dual **`Apache-2.0`**/`MIT` Rust FFI generator for C, C++, JS/TS, Dart, Kotlin, and Python. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `rust-diplomat/diplomat` (`951` stars, `91` forks), and docs book. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community + Unicode/ICU4X contributors. |
| **Sales Motion & Adoption Loop** | Pulls teams blocked by `uniffi-rs` or `cbindgen` `MPL-2.0` licensing policies. |
| **Ecosystem, Partnerships & Moats** | Real ICU4X scale proof and stable `diplomat-runtime` versioning policy. |
| **Retention, Expansion & Risks** | Growing permissive alternative; `nanobind` edge cases (`#1392`, `#1370`) require hardening. |

### Sharbh Counter-GTM Playbook

* **WASI-first boundary:** Use `wit-bindgen` + `wasmtime` for plugins; reserve **`diplomat`** strictly as optional **`Interop`** for non-Wasm SDK exports.
* **Verify licenses directly:** Document dual **`Apache-2.0`** and **`MIT`** despite GitHub API returning `NOASSERTION`.
* **Gate `nanobind` strictly:** Require contiguous-array validation and callback-exception tests before shipping Python bindings.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes diplomat Effective Today

* Production ICU4X-backed dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust FFI generator (`951` stars, `v0.18.0`, `0` GHSAs) covering six-plus host languages without `MPL-2.0`.

### 2. How Sharbh Outperforms or Uses It

* **Preferred FFI `Interop`:** Replaces **`MPL-2.0`** `cbindgen` and `uniffi-rs` whenever external direct FFI bindings are genuinely required.
* **Stronger isolation default:** Keeps Sharbh's own extension plane memory-sandboxed inside `WASI 0.3` / `wasmtime`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* In-process memory sharing across garbage-collected Python/NumPy hosts (`#1392`, `#1370`).
* GitHub API `NOASSERTION` ambiguity forcing manual license file inspection.
* Frequent minor version bumps (`v0.16` -> `v0.18` in five months).

---

## Primary Sources

* [rust-diplomat/diplomat Repository (Apache-2.0 / MIT)](https://github.com/rust-diplomat/diplomat)
* [Diplomat Documentation Book](https://rust-diplomat.github.io/diplomat/)
* [diplomat `v0.18.0` Release Notes](https://github.com/rust-diplomat/diplomat/releases/tag/v0.18.0)
* [Issue `#1392`: `nanobind` strided NumPy arrays](https://github.com/rust-diplomat/diplomat/issues/1392)
* [Issue `#1370`: `nanobind` callback exception segfault](https://github.com/rust-diplomat/diplomat/issues/1370)

---

## Cross-References

* [cbindgen Dossier](../cbindgen/README.md)
* [uniffi-rs Dossier](../uniffi-rs/README.md)
* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
