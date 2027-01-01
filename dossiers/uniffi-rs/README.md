# uniffi-rs

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [mozilla/uniffi-rs](https://github.com/mozilla/uniffi-rs) | [mozilla.github.io/uniffi-rs](https://mozilla.github.io/uniffi-rs/)
* **Access & License:** Weak copyleft, **`MPL-2.0`** (`LICENSE`, excluded by Sharbh license allowlist)
* **Language / Stack:** **Rust** multi-crate workspace (`uniffi`, `uniffi_bindgen`, `uniffi-bindgen-kotlin-jni`, `uniffi_build`, `uniffi_core`, `uniffi_macros`, `uniffi_meta`, `uniffi_parse_rs`, `uniffi_pipeline`, `uniffi_udl`, `weedle2`) generating Kotlin, Swift, Python, and Ruby bindings
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **uniffi-rs** (`mozilla/uniffi-rs`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `mozilla/uniffi-rs` | SPDX `MPL-2.0` | release `v0.33.0` | stars `5282` | pushed `2026-12-31` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `uniffi-bindgen` and `uniffi-bindgen-kotlin-jni` CLI tools for multi-language code generation. |
| **TUI** | None | Non-interactive build tool and Rust workspace only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Static documentation book at `mozilla.github.io/uniffi-rs/` only. |
| **Mobile** | Partial | Target output generator for Android (Kotlin JNA/JNI) and iOS (Swift); no mobile app itself. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `5,282` stars, `385` forks, and `328` open issues on `mozilla/uniffi-rs` (`main` branch, pushed `2026-12-31`).
* **Verified releases (tags & `CHANGELOG.md`):** Latest **`v0.33.0`** (`2026-11-20`), after **`v0.32.2`** (`2026-09-22`), **`v0.32.1`** (`2026-09-08`), **`v0.32.0`** (`2026-06-30`), **`v0.31.2`** (`2026-06-16`), and **`v0.31.0`** (`2026-01-14`).
* **Live Security Advisories (`1` published GHSA, verified `2027-01-01`):** `GHSA-mrxp-mvfr-53r7` (medium, `2026-12-03`, use-after-free in generated Kotlin bindings).

---

## Core Concepts and Technical Mechanisms

* **Dual interface definitions:** Accepts WebIDL-style `.udl` files (`weedle2`, `uniffi_udl`) or Rust proc-macro attributes (`uniffi_macros`, `uniffi_parse_rs`).
* **Multi-crate workspace pipeline:** Normalizes metadata across `uniffi_meta`, `uniffi_pipeline`, `uniffi_core`, and `uniffi_build` before emitting host bindings.
* **Multi-language target backends:** Generates Kotlin (`uniffi_bindgen` JNA and `uniffi-bindgen-kotlin-jni` JNI), Swift, Python, and Ruby wrappers.
* **Backend configuration knobs:** `uniffi.toml` supports `bindings.kotlin.loader_function`, Swift `generate_codable_types`, and Swift `separate_modules_per_crate`.
* **Async callback dispatch:** Bridges Rust futures with host async runtimes; unreleased `CHANGELOG.md` notes Kotlin async callbacks moved to `Dispatchers.Unconfined` (`#3125`).
* **Foreign async drop leak fix:** Post-`v0.33.0` fixes on `main` free dropped foreign async objects, buffers, and errors (`#3155`).
* **Language ergonomics fixes:** Escapes Ruby callback keywords consistently (`#3160`) and adds positional Python `match` patterns (`#2842`).
* **Release cadence:** Shipped `v0.33.0` (`2026-11-20`) following `v0.32.2` (`2026-09-22`) and `v0.31.0` (`2026-01-14`) across three `2026` minor cycles.
* **Kotlin memory-safety defects:** Tracks `GHSA-mrxp-mvfr-53r7` (`2026-12-03` Kotlin UAF) and open `#3176` (`RustCallStatus` aliased under two `&mut` references on callback re-entry).
* **Why Sharbh marks it Disqualified:** **`MPL-2.0`** is excluded from Sharbh's Cargo license allowlist (`AGENTS.md` Section 1); Sharbh forbids linking or copying `uniffi-rs` code.

```mermaid
flowchart LR
    Src["Rust Crate (UDL / proc-macros)"] --> Meta["uniffi_meta + uniffi_pipeline"]
    Meta --> Kt["Kotlin (JNA / JNI)"]
    Meta --> Sw["Swift Modules"]
    Meta --> PyRb["Python / Ruby"]
    Sharbh["Sharbh Core (Apache-2.0, Disqualified)"] -. "No linkage" .-> Meta
```

---

## Release Notes and Feature Evolution

* **`v0.33.0` (`2026-11-20`, `MPL-2.0`):** Latest minor release advancing `uniffi-bindgen-kotlin-jni`, Swift Codable options, and Python match-pattern support (`#2842`).
* **Rapid 2026 minor cadence:** Shipped `v0.31.0` (`2026-01-14`), `v0.32.0` (`2026-06-30`), and `v0.33.0` (`2026-11-20`) plus four patch releases.
* **Post-`0.33.0` fixes on `main`:** Added custom Kotlin `loader_function`, escaped Ruby keywords in callbacks (`#3160`), and freed dropped foreign async results (`#3155`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration file:** `uniffi.toml` configures per-language options including `bindings.kotlin.loader_function`, Swift `generate_codable_types`, and Swift `separate_modules_per_crate`.
* **Trust scope:** Emits unsafe FFI scaffolding directly into host language wrappers; memory-safety bugs in generated templates hit every consumer (`GHSA-mrxp-mvfr-53r7`, `#3176`).
* **Keybindings:** Non-interactive build tool only.

---

## Developer Workflow Analysis

1. **Declare exported interface:** Write `.udl` definitions or annotate Rust structs, enums, and traits with `uniffi` proc-macros.
2. **Generate host bindings:** Run `uniffi-bindgen` (or `uniffi-bindgen-kotlin-jni`) during mobile or desktop builds.
3. **Compile and link native library:** Package `cdylib` / `staticlib` artifacts alongside generated Kotlin, Swift, Python, or Ruby files.
4. **Audit callback re-entry safety:** Test concurrent garbage collection and re-entrant callbacks across host runtimes (`#3176`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `5,282` stars, `385` forks, and `328` open issues on `mozilla/uniffi-rs` (`MPL-2.0`).
* **Advisory history:** `1` published GHSA (`GHSA-mrxp-mvfr-53r7`, medium, `2026-12-03`).
* **FFI call overhead & memory use:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Kotlin use-after-free (`GHSA-mrxp-mvfr-53r7`, medium, `2026-12-03`):** Generated Kotlin bindings suffer use-after-free when an object argument is garbage-collected during a call.
* **Aliased `&mut` callback bug (`#3176`, open `2026-12-26`):** On Kotlin `0.33.0`, the per-thread `RustCallStatus` buffer ends up behind two live `&mut` references when a callback re-enters Rust (undefined behavior).
* **Foreign async leak (`#3155`, fixed on `main`):** Dropped Rust futures leaked returned foreign objects, buffers, and errors.
* **License exclusion (`MPL-2.0`):** Weak copyleft blocks inclusion inside Sharbh's `Apache-2.0` workspace.

---

## Architectural Trade-offs and Limitations

* **Zero-boilerplate mobile FFI vs. subtle GC lifetimes:** Bridging Rust ownership with JVM/Swift/Python/Ruby collectors creates delicate bugs (`GHSA-mrxp-mvfr-53r7`, `#3176`).
* **Frequent breaking minor bumps:** Three minor releases in `2026` force downstream template regeneration.
* **`MPL-2.0` copyleft:** Excluded by Sharbh's Cargo allowlist.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Popular multi-language Rust FFI (`5,282` stars). | **`MPL-2.0`** excluded from Sharbh allowlist. |
| Very active (`2026-12-31`); Kotlin JNI + Swift. | Kotlin UAF GHSA + `#3176` `&mut` aliasing UB. |

| Opportunities | Threats |
| :--- | :--- |
| Public UX informs WASI/WIT multi-target tools. | GC lifetime bugs erode generated-code trust. |
| Replaces hand-written JNI/Swift glue in apps. | WIT Component Model offers safer sandboxing. |

* **Strategic takeaway:** Keep **`uniffi-rs`** **`Disqualified`** under `MPL-2.0`; study its multi-language UX while using `wit-bindgen` (`Apache-2.0 WITH LLVM-exception`) for Sharbh's plugin boundaries.

---

## Competitive Positioning and TCO

| Dimension | uniffi-rs (`v0.33.0`) | cbindgen (`0.29.4`) | wit-bindgen (`v0.64.1`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MPL-2.0`** | **`MPL-2.0`** | **`Apache-2.0 WITH LLVM-exception`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | **`Interop`** | Core platform |
| Implementation lang | Rust | Rust | Rust | Pure Rust |
| Primary role | Mobile/script Rust FFI | Rust -> C headers | WASI Component Model | Local-first ADE |
| Published GHSAs | `1` (`2026`) | `0` | Refer to dossier | N/A |

* **Operational TCO:** High policy cost under permissive-only allowlists plus ongoing review of generated unsafe wrapper templates.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Shares one Rust core library across Android Kotlin, iOS Swift, Python, and Ruby clients.
* **Security engineer:** Audits generated FFI memory lifetimes (`GHSA-mrxp-mvfr-53r7`, `#3176`) and `MPL-2.0` boundaries.
* **SRE / operator:** Tracks native library loader paths and release cadence across mobile builds.
* **Developer:** Avoids hand-authoring JNI, Swift, and Python C-extension glue.
* **Switching costs and lock-in:** High for consumers using `uniffi` proc-macros across four languages; churn triggers include `MPL-2.0` compliance rules and generated GC/re-entry UB bugs.

---

## STRIDE Threat Model

| Category | Risk in uniffi-rs (`v0.33.0`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Custom Kotlin `loader_function` loads wrong lib | Verify signed native artifact digest |
| **Tampering** | `&mut` aliasing corrupts `RustCallStatus` (`#3176`) | Use sandboxed WASI/IPC instead of shared TLS |
| **Repudiation** | Missing trace across Rust-to-foreign callbacks | Log structured span IDs at IPC boundary |
| **Information Disclosure** | Use-after-free reads freed memory (`GHSA-mrxp-mvfr-53r7`) | Keep plugins in isolated Wasm/process memory |
| **Denial of Service** | Foreign async drops leak buffers (`#3155`) | Enforce bounded arenas and cancellation |
| **Elevation of Privilege** | License violation via `MPL-2.0` crates | Block `MPL-2.0` via `cargo deny` gate |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Kotlin GC frees active object (`GHSA-mrxp-mvfr-53r7`) | High | Medium | Use-after-free / crash | Stress GC tests | Upgrade past patched release |
| Re-entrant callback aliases `&mut` (`#3176`) | Critical | Medium | Rust UB / corrupted status | Miri / ASan | Avoid re-entrant Kotlin callbacks |
| Foreign async leak (`#3155`) | Medium | Medium | Gradual RSS growth | Leak sanitizer | Track fix past `v0.33.0` |
| `MPL-2.0` enters Sharbh graph | High | Low | Allowlist failure | `cargo deny` | Remove dependency immediately |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Mobile teams (Mozilla Firefox iOS/Android, fintech, crypto wallets) sharing Rust cores. |
| **Positioning & Messaging** | Multi-language bindings generator turning one Rust library into Kotlin, Swift, Python, and Ruby SDKs. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `mozilla/uniffi-rs` (`5,282` stars, `385` forks), and Mozilla docs. |
| **Pricing, Packaging & Monetization** | Free **`MPL-2.0`** OSS (`$0`); backed by Mozilla Application Services. |
| **Sales Motion & Adoption Loop** | Powers production Firefox mobile Rust components, driving wide ecosystem trust. |
| **Ecosystem, Partnerships & Moats** | First-class Kotlin/Swift async and proc-macro support unmatched by raw `cbindgen`. |
| **Retention, Expansion & Risks** | Deep lock-in via generated SDKs, offset by `MPL-2.0` friction and subtle host-GC UB (`#3176`). |

### Sharbh Counter-GTM Playbook

* **Block `MPL-2.0` strictly:** Keep `uniffi-rs` excluded from Sharbh's workspace and `deny.toml` allowlist.
* **Sandbox cross-language extensions:** Favor `WASI 0.3` Component Model (`wit-bindgen`) and framed IPC over in-process GC-coupled FFI.
* **Zero re-entrant aliasing:** Never expose shared mutable thread-local buffers across async foreign callbacks.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes uniffi-rs Effective Today

* Widely adopted multi-language Rust FFI generator (`5,282` stars, `v0.33.0`) covering Kotlin (JNA/JNI), Swift, Python, and Ruby with async callback support.

### 2. How Sharbh Outperforms or Uses It

* **Excluded (`Disqualified`):** Cannot enter Sharbh's **`Apache-2.0`** workspace because of **`MPL-2.0`**.
* **Safer extension plane:** Uses memory-isolated WASI Component Model (`wit-bindgen`) and typed daemon IPC instead of generated in-process unsafe wrappers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Weak copyleft **`MPL-2.0`** licensing.
* Host-GC use-after-free (`GHSA-mrxp-mvfr-53r7`) and re-entrant `&mut` aliasing (`#3176`).
* Memory leaks on dropped foreign async futures (`#3155`).

---

## Primary Sources

* [mozilla/uniffi-rs Repository (MPL-2.0)](https://github.com/mozilla/uniffi-rs)
* [UniFFI Documentation](https://mozilla.github.io/uniffi-rs/)
* [uniffi-rs `CHANGELOG.md`](https://github.com/mozilla/uniffi-rs/blob/main/CHANGELOG.md)
* [`GHSA-mrxp-mvfr-53r7`: Kotlin use-after-free](https://github.com/mozilla/uniffi-rs/security/advisories/GHSA-mrxp-mvfr-53r7)
* [Issue `#3176`: Kotlin `RustCallStatus` `&mut` aliasing](https://github.com/mozilla/uniffi-rs/issues/3176)

---

## Cross-References

* [cbindgen Dossier](../cbindgen/README.md)
* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [bindgen Dossier](../bindgen/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
