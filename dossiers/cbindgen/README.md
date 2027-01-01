# cbindgen

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [mozilla/cbindgen](https://github.com/mozilla/cbindgen)
* **Access & License:** Weak copyleft, **`MPL-2.0`** (`LICENSE`, excluded by Sharbh license allowlist)
* **Language / Stack:** **Rust** (`edition = "2021"`, MSRV `1.74`) C and C++ header generator from Rust crates (`syn 3.0`, `proc-macro2`, `quote`, `toml 0.9`, `serde_json`, `clap 4.3`, `heck`, `indexmap`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **cbindgen** (`mozilla/cbindgen`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `mozilla/cbindgen` | SPDX `MPL-2.0` | release `0.29.4` | stars `2974` | pushed `2026-08-22` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships the `cbindgen` CLI binary (optional `clap` feature) for generating `.h` / `.hpp` headers. |
| **TUI** | None | Non-interactive CLI and Rust `build.rs` library crate only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Markdown docs (`docs.md`, `internals.md`) inside repository only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,974` stars, `398` forks, and `296` open issues on `mozilla/cbindgen` (`main` branch, pushed `2026-08-22`).
* **Verified releases:** Latest **`0.29.4`** (`2026-06-10`), after **`0.29.3`** (`2026-06-10`), **`0.29.2`** (`2026-04-01`), **`0.29.0`** (`2025-05-20`), and **`0.28.0`** (`2025-01-15`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-01`):** No root `SECURITY.md` present.

---

## Core Concepts and Technical Mechanisms

* **AST-based header emission:** Parses Rust source files via `syn 3.0` (`full`, `fold`, `parsing`, `printing`, `clone-impls`, `extra-traits`) and builds an internal IR for C, C++, or Cython headers.
* **Token and macro foundation:** Uses `proc-macro2 1.0.60` and `quote 1` to reconstruct signatures and type definitions from syntax trees.
* **No `libclang` runtime required:** Operates purely on Rust syntax trees and configuration files rather than executing `clang` or `libclang`.
* **TOML and JSON configuration:** Reads `cbindgen.toml` (documented via `template.toml`) with `toml 0.9`, `serde`, and `serde_json`.
* **Deterministic output formatting:** Uses `heck 0.5` and `indexmap 2.1.0` to maintain stable identifier casing and declaration ordering.
* **Optional CLI feature gate:** Enables `default = ["clap"]` (`clap 4.3`) so library consumers using `build.rs` can drop CLI dependencies.
* **Experimental IR feature:** Exposes `unstable_ir` inside `Cargo.toml` for external tooling inspecting intermediate declarations.
* **Edition, MSRV, and release state:** Targets `edition = "2021"` and `rust-version = "1.74"` with latest release `0.29.4` (`2026-06-10`).
* **Pointer qualifier defect (`#1206`):** Misplaces `const` on `pub static LOG_LEVEL: &u32`, allowing C callers to reassign the pointer and crash.
* **Why Sharbh marks it Disqualified:** **`MPL-2.0`** is excluded from Sharbh's Cargo license allowlist (`AGENTS.md` Section 1); Sharbh cannot link, vendor, or copy `cbindgen` code (and `ADR-0009` Track B C11 emission stays independent).

```mermaid
flowchart LR
    Rs["Rust Crate (extern C)"] --> Syn["syn 3.0 AST Parser"]
    Cfg["cbindgen.toml"] --> IR["cbindgen IR (MPL-2.0)"]
    Syn --> IR
    IR --> H["Generated C / C++ / Cython Headers"]
    Sharbh["Sharbh Core (Apache-2.0, Disqualified)"] -. "No linkage" .-> IR
```

---

## Release Notes and Feature Evolution

* **`0.29.4` and `0.29.3` (`2026-06-10`, `MPL-2.0`):** Back-to-back patch releases keeping `syn 3.0` compatibility current.
* **`0.29.2` (`2026-04-01`) and `0.29.0` (`2025-05-20`):** Maintenance updates after `0.28.0` (`2025-01-15`).
* **Slow recent commit velocity:** Pushed `2026-08-22` with `296` open issues reflecting mature maintenance-mode posture.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration file:** `cbindgen.toml` (documented via `template.toml` and `docs.md`), specifying language (`C`, `C++`, `Cython`), include guards, header banners, and export filters.
* **Trust scope:** Reads crate source trees and emits header files during builds; no network calls.
* **Keybindings:** Non-interactive CLI and `build.rs` API only.

---

## Developer Workflow Analysis

1. **Annotate FFI items:** Export `extern "C"` functions and `#[repr(C)]` structs inside Rust source code.
2. **Configure `cbindgen.toml`:** Set target language, prefix rules, and parsed crate exclusions.
3. **Run via CLI or `build.rs`:** Generate deterministic C/C++ header files during compilation.
4. **Audit emitted qualifiers:** Manually verify `const` placement on pointers and statics (`#1206`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,974` stars, `398` forks, and `296` open issues on `mozilla/cbindgen` (`MPL-2.0`).
* **Advisory history:** `0` published GHSAs verified `2027-01-01`.
* **Header generation latency & memory:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** No formal advisories filed, though header miscompilation causes memory safety bugs in C callers.
* **Misplaced `const` qualifier (`#1206`, open `2026-12-20`):** `const` lands on the wrong side for `pub static LOG_LEVEL: &u32`, permitting C code to reassign the pointer and crash.
* **Weak copyleft license (`MPL-2.0`):** Excluded by Sharbh's Cargo allowlist; cannot enter Track A crates or build scripts.
* **Macro-blind AST parsing:** Relying on `syn` without full rustc expansion misses complex macro-generated exports.

---

## Architectural Trade-offs and Limitations

* **Fast `syn` parsing vs. semantic accuracy:** Avoids `rustc` type-checking but misrenders subtle Rust qualifiers and macro output (`#1206`).
* **Single-direction Rust-to-C:** Pairs with `bindgen` (`BSD-3-Clause`) for the opposite C-to-Rust direction.
* **`MPL-2.0` licensing barrier:** File-level copyleft blocks direct reuse in permissive `Apache-2.0` workspaces.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature Rust-to-C/C++ standard (`2,974` stars). | **`MPL-2.0`** excluded from Sharbh allowlist. |
| Pure `syn 3.0` parser; no `libclang` needed. | `const` placement bug (`#1206`); `296` open issues. |

| Opportunities | Threats |
| :--- | :--- |
| Public UX informs clean-room C ABI emitters. | Compiler-backed tools (`crubit`, WIT) supersede AST guesses. |
| `unstable_ir` shows minimal IR design patterns. | Silent ABI mismatch causes UB in C consumers. |

* **Strategic takeaway:** Keep **`cbindgen`** **`Disqualified`** under `MPL-2.0`; study its public `template.toml` concepts only if Sharbh ever needs a clean-room `Apache-2.0` C header emitter.

---

## Competitive Positioning and TCO

| Dimension | cbindgen (`0.29.4`) | bindgen (`v0.73.2`) | cxx (`1.0.206`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MPL-2.0`** | **`BSD-3-Clause`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust | Rust | Pure Rust |
| Primary role | Rust -> C/C++ headers | C/C++ -> Rust bindings | Safe Rust/C++ bridge | Local-first ADE |
| Published GHSAs | `0` | Refer to dossier | Refer to dossier | N/A |

* **Operational TCO:** Legal compliance risk for strict permissive allowlists plus manual header verification for subtle C pointer qualifiers (`#1206`).

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Publishes C ABI headers from Rust libraries consumed by legacy C or C++ applications.
* **Security engineer:** Audits generated `const` qualifiers and license compliance across build dependencies.
* **SRE / operator:** Tracks `MPL-2.0` exclusions inside `cargo deny` policies.
* **Developer:** Automates `.h` regeneration inside external non-Sharbh projects using `build.rs`.
* **Switching costs and lock-in:** Low — `cbindgen.toml` configs are small; churn triggers include `MPL-2.0` policy gates, macro-expansion gaps, and pointer qualifier bugs (`#1206`).

---

## STRIDE Threat Model

| Category | Risk in cbindgen (`0.29.4`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Forged or stale `.h` out of sync with Rust ABI | Prefer WASI Component Model (`wit-bindgen`) |
| **Tampering** | Wrong `const` lets C mutate static pointer (`#1206`) | Ban `cbindgen` in Track A; test C ABI strictly |
| **Repudiation** | Missing build provenance for generated headers | Hash generated artifacts inside build receipts |
| **Information Disclosure** | Accidental export of internal crate symbols | Default-deny symbol visibility in exports |
| **Denial of Service** | C caller dereferences corrupted static pointer | Zero unsafe C bridges inside core daemon |
| **Elevation of Privilege** | License contamination via `MPL-2.0` linkage | Block `MPL-2.0` via `cargo deny` check |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `const` qualifier bug crashes C caller (`#1206`) | High | Medium | Runtime segfault / UB | C compile + ASan test | Patch header manually or switch tool |
| `MPL-2.0` crate enters Sharbh graph | High | Low | License policy violation | `cargo deny` CI gate | Remove dependency immediately |
| Macro-generated `extern "C"` omitted | Medium | High | Missing symbols at link time | Linker test | Expand macros or avoid proc-macro FFI |
| Unmaintained `syn` bump breaks build | Low | Medium | Build failure on new Rust | CI matrix | Pin MSRV and tool version |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Mozilla/Gecko engineers and Rust library authors exporting C/C++ headers. |
| **Positioning & Messaging** | Zero-`libclang` Rust-to-C header generator driven by `syn` and `cbindgen.toml`. |
| **Distribution & Acquisition Channels** | Distributed via crates.io (`cbindgen`) and `mozilla/cbindgen` (`2,974` stars, `398` forks). |
| **Pricing, Packaging & Monetization** | Free **`MPL-2.0`** OSS (`$0`); sponsored historically by Mozilla. |
| **Sales Motion & Adoption Loop** | Drop-in `build.rs` or CLI step for mixed Rust/C++ repositories. |
| **Ecosystem, Partnerships & Moats** | Entrenched in Firefox and embedded Rust projects needing C header emission. |
| **Retention, Expansion & Risks** | High legacy adoption, challenged by `MPL-2.0` exclusions, `296` open issues, and WIT/WASI. |

### Sharbh Counter-GTM Playbook

* **Enforce `MPL-2.0` boundary:** Keep `cbindgen` blocked in Sharbh's `deny.toml` and Cargo license allowlist.
* **Prefer `WIT` / Component Model:** Use `wit-bindgen` (`Apache-2.0 WITH LLVM-exception`) for cross-language boundaries instead of raw C headers.
* **Clean-room Track B only:** Note ADR-0009's strict ISO C11 emission inside excluded submodule `./shulni` has zero dependency on `cbindgen`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cbindgen Effective Today

* Battle-tested Rust-to-C/C++ header emitter (`2,974` stars, `0.29.4`) requiring only `syn 3.0` with zero `libclang` installation.

### 2. How Sharbh Outperforms or Uses It

* **Excluded (`Disqualified`):** Cannot enter Sharbh's **`Apache-2.0`** core due to **`MPL-2.0`** licensing.
* **Better cross-language story:** Sharbh favors sandboxed `WASI 0.3` / `WIT` contracts (`wit-bindgen`) over raw unsafe C headers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Weak copyleft **`MPL-2.0`** dependency contamination.
* Syntactic-only AST parsing that drops macro context and misplaces C `const` qualifiers (`#1206`).
* Missing root `SECURITY.md` despite heavy downstream browser/systems usage.

---

## Primary Sources

* [mozilla/cbindgen Repository (MPL-2.0)](https://github.com/mozilla/cbindgen)
* [cbindgen `0.29.4` Release Notes](https://github.com/mozilla/cbindgen/releases/tag/0.29.4)
* [Issue `#1206`: Misplaced `const` on `pub static LOG_LEVEL: &u32`](https://github.com/mozilla/cbindgen/issues/1206)

---

## Cross-References

* [bindgen Dossier](../bindgen/README.md)
* [cxx Dossier](../cxx/README.md)
* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [uniffi-rs Dossier](../uniffi-rs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
