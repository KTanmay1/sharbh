# autocxx

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [google/autocxx](https://github.com/google/autocxx) | [docs.rs/autocxx](https://docs.rs/autocxx)
* **Access & License:** Archived upstream (`archived: true`), dual **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2021"`, MSRV `1.77`, `resolver = "2"`) C++ interop generator combining `bindgen`, `cxx 1.0.78`, `moveit 0.6`, and `aquamarine 0.1`
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **autocxx** (`google/autocxx`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `google/autocxx` | SPDX `Apache-2.0` | release `v0.30.0` | stars `2560` | pushed `2026-09-15` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Workspace includes `gen/` and `tools/` helpers alongside the `build.rs` / proc-macro library API. |
| **TUI** | None | No terminal UI. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | API docs at `docs.rs/autocxx` only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,560` stars, `176` forks, and `139` open issues on `google/autocxx` (**archived** upstream, pushed `2026-09-15`).
* **Verified releases:** Final release **`v0.30.0`** (`2025-03-03`), after **`v0.29.1`** (`2025-03-03`), **`v0.29.0`** (`2025-02-26`), **`v0.28.0`** (`2025-02-24`), and **`v0.27.1`** (`2025-01-08`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-01`):** Repository is read-only archived; receives zero upstream fixes.

---

## Core Concepts and Technical Mechanisms

* **`bindgen` + `cxx` hybrid bridge:** Parses existing C++ headers via `libclang` (`bindgen`) and emits safe Rust/C++ bridge declarations targeting `cxx 1.0.78`.
* **In-place C++ move semantics:** Integrates `moveit 0.6` (`features = ["cxx"]`) to handle non-trivial C++ constructors and destructors safely.
* **Multi-crate workspace layout:** Splits `macro/`, `engine/`, `gen/`, `parser/`, `tools/`, `demo/`, `examples/`, and `integration-tests/` across separate crates.
* **Inline `include_cpp!` proc-macro:** Drives code generation via `autocxx-macro 0.30.0` paired with `aquamarine 0.1` doc diagrams and `build.rs` integration.
* **Feature and resolver baseline:** Exposes the optional `arbitrary_self_types` feature inside a `resolver = "2"` workspace.
* **Legacy Rust edition and MSRV:** Remains pinned at `edition = "2021"` and `rust-version = "1.77"` with zero planned upgrades.
* **Final release and archival:** Froze at `v0.30.0` (`2025-03-03`) before Google archived the repository (`archived: true`, `pushed_at: 2026-09-15`).
* **Open toolchain breakage:** Leaves `#1509` (broken on Clang 22) and `#1513` (ABIX ABI fact layer discussion) unresolved on `main`.
* **Upstream deprecation notice:** Root `README.md` recommends `cxx` or `google/crubit` for new projects and points existing users to community fork `Choochmeque/autocxx`.
* **Why Sharbh marks it Disqualified:** Per `AGENTS.md` Section 2, archived upstream repositories are **`Disqualified`** from Sharbh dependency and runtime usage despite permissive licensing.

```mermaid
flowchart LR
    Cpp["Existing C++ Headers"] --> Bg["bindgen (libclang)"]
    Bg --> Eng["autocxx-engine (ARCHIVED)"]
    Eng --> Cxx["cxx 1.0.78 + moveit 0.6"]
    Cxx --> Rs["Rust Caller"]
    Succ["Replacement: cxx / google/crubit"] -. "Recommended" .-> Eng
```

---

## Release Notes and Feature Evolution

* **`v0.30.0` (`2025-03-03`, `Apache-2.0` and `MIT`):** Final tagged release from Google before archival (`pushed_at: 2026-09-15`).
* **Rapid final patch cluster:** `v0.28.0` (`2025-02-24`), `v0.29.0` (`2025-02-26`), `v0.29.1` (`2025-03-03`), and `v0.30.0` (`2025-03-03`).
* **Archived read-only state:** Open issues `#1509` (broken on Clang 22) and `#1513` (ABIX ABI fact layer) remain unresolved.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration surface:** Inline `include_cpp!` proc-macros (`autocxx-macro 0.30.0`) and `build.rs` builder configuration; optional feature `arbitrary_self_types`.
* **Trust scope:** Executes `libclang` over C++ headers at build time; unmaintained against newer Clang releases (`#1509`).
* **Keybindings:** Non-interactive build tool only.

---

## Developer Workflow Analysis

1. **Avoid for new projects:** Follow upstream guidance and select `cxx` or `google/crubit` instead.
2. **Audit legacy users:** Check existing build graphs for `autocxx 0.30.0` hitting Clang 22 breaks (`#1509`).
3. **Plan migration path:** Move hand-written boundaries to `cxx`, raw C headers to `bindgen`, or evaluate maintained forks explicitly.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,560` stars, `176` forks, and `139` open issues (`archived: true`).
* **Advisory history:** `0` published GHSAs verified `2027-01-01`; archived status means zero future advisories or patches.
* **Build overhead & generated size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Archived maintenance cliff:** Zero upstream security updates after archival (`pushed_at: 2026-09-15`, final tag `2025-03-03`).
* **Clang 22 breakage (`#1509`, open `2026-06-02`):** Fails to build against modern Clang 22 toolchains.
* **C++ header complexity (`139` open issues):** Inheriting both `libclang` parser fragility and `cxx` bridge limits creates recurring edge-case bugs.

---

## Architectural Trade-offs and Limitations

* **Automated C++ bridge vs. parser fragility:** Eliminates hand-authored `cxx` blocks at the cost of fragile `libclang` AST translation (`#1509`).
* **Archived single-sponsor risk:** Google pivoted C++ interop investment toward `google/crubit`, stranding `autocxx` users.
* **Old MSRV/edition baseline:** Stuck at `edition = "2021"` and `rust-version = "1.77"`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dual **`Apache-2.0`** and **`MIT`** (`2,560` stars). | **Archived upstream**; broken on Clang 22 (`#1509`). |
| Combines `bindgen` automation with `cxx` safety. | `139` open issues; stalled at `v0.30.0` (`2025-03`). |

| Opportunities | Threats |
| :--- | :--- |
| Historical reference for C++ ABI lessons (`#1513`). | Unmaintained deps expose legacy builds to CVEs. |
| Community fork `Choochmeque/autocxx` exists. | `google/crubit` and `cxx` replace it cleanly. |

* **Strategic takeaway:** Keep **`autocxx`** **`Disqualified`** due to archival status; direct any needed C++/Rust interop toward `cxx` (`Interop`) or `bindgen` (`Interop`).

---

## Competitive Positioning and TCO

| Dimension | autocxx (`v0.30.0`) | cxx (`1.0.206`) | bindgen (`v0.73.2`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`BSD-3-Clause`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** (archived) | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust | Rust | Pure Rust |
| Primary role | Archived C++/Rust generator | Safe Rust/C++ bridge | C/C++ -> Rust bindings | Local-first ADE |
| Published GHSAs | `0` (archived) | Refer to dossier | Refer to dossier | N/A |

* **Operational TCO:** High long-term maintenance cost due to archival and Clang 22 toolchain breakage (`#1509`).

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Migrates legacy Chrome/C++ interop away from archived `autocxx` toward `cxx` or `crubit`.
* **Security engineer:** Flags archived dependencies lacking security patch commitments.
* **SRE / operator:** Tracks Clang toolchain upgrades that break `autocxx` builds (`#1509`).
* **Developer:** Selects maintained FFI tools (`cxx`, `bindgen`) for new external bindings.
* **Switching costs and lock-in:** Moderate — `include_cpp!` blocks map back to explicit `cxx` bridges; churn triggers are archival and Clang 22 failure.

---

## STRIDE Threat Model

| Category | Risk in autocxx (`v0.30.0`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Stale fork confusion after archival | Reject archived upstream crates by policy |
| **Tampering** | Mis-translated C++ ABI across Clang 22 (`#1509`) | Keep pure-Rust Track A free of C++ FFI |
| **Repudiation** | Missing upstream advisory updates | Enforce `cargo audit` unmaintained checks |
| **Information Disclosure** | Undefined behavior from stale `moveit` bridge | No linkage into Sharbh core binaries |
| **Denial of Service** | Broken builds on modern OS Clang upgrades | Use `cxx` (no `libclang`) only when needed |
| **Elevation of Privilege** | Memory corruption in unpatched generated glue | Isolate external native tools as `Interop` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Build fails on Clang 22 (`#1509`) | High | High | CI pipeline blocked | Toolchain matrix | Migrate to `cxx` or `crubit` |
| Unpatched transitive CVE | High | Medium | Build-time exposure | `cargo audit` | Replace archived crate |
| Subtle C++ destructor UB | Critical | Medium | Runtime memory corruption | ASan / UBSan | Avoid auto-generated C++ bridges |
| Fork divergence confusion | Low | Medium | Audit drift | Source pinning | Keep **`Disqualified`** in catalog |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Former Google/Chromium Rust-C++ migration teams maintaining legacy `include_cpp!` crates. |
| **Positioning & Messaging** | Officially retired experiment superseded by `cxx` and `google/crubit`. |
| **Distribution & Acquisition Channels** | Archived GitHub repo `google/autocxx` (`2,560` stars) and frozen crates.io `0.30.0`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); zero active sponsorship. |
| **Sales Motion & Adoption Loop** | End-of-life banner actively routes new users away to `cxx`, `crubit`, or a fork. |
| **Ecosystem, Partnerships & Moats** | Historical bridge between `bindgen`, `cxx`, and `moveit`; no active moat remains. |
| **Retention, Expansion & Risks** | Active migration outflow driven by archival and Clang 22 incompatibility (`#1509`). |

### Sharbh Counter-GTM Playbook

* **Zero archived dependencies:** Reject `google/autocxx` automatically inside Sharbh dependency audits.
* **Pure-Rust preference:** Avoid C++ header parsing inside Track A; use `cxx` (`Interop`) strictly for rare optional C++ targets.
* **Track `crubit` separately:** Evaluate maintained successors only when real C++ interop requirements emerge.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes autocxx Effective Today

* Historically unified `bindgen` automation with `cxx` safety and `moveit` semantics (`2,560` stars, dual **`Apache-2.0`** and **`MIT`**).

### 2. How Sharbh Outperforms or Uses It

* **Excluded (`Disqualified`):** Archived upstream repositories cannot enter Sharbh builds.
* **Maintained alternatives:** Directs unavoidable external C++ interop to `cxx` or `bindgen` (`Interop`).

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Single-sponsor archival leaving `139` open issues and Clang 22 breakage (`#1509`) unresolved.
* Tight coupling to `libclang` AST quirks across C++ compiler releases.
* Stalled `edition = "2021"` / `v0.30.0` dependency pins.

---

## Primary Sources

* [google/autocxx Repository (Archived, Apache-2.0 / MIT)](https://github.com/google/autocxx)
* [autocxx `v0.30.0` Release Notes](https://github.com/google/autocxx/releases/tag/v0.30.0)
* [Issue `#1509`: Broken on Clang 22](https://github.com/google/autocxx/issues/1509)
* [Issue `#1513`: ABIX ABI fact layer discussion](https://github.com/google/autocxx/issues/1513)

---

## Cross-References

* [cxx Dossier](../cxx/README.md)
* [bindgen Dossier](../bindgen/README.md)
* [cbindgen Dossier](../cbindgen/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
