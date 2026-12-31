# wasm-tools

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [bytecodealliance/wasm-tools](https://github.com/bytecodealliance/wasm-tools)
* **Access & License:** Open-source permissive, **`Apache-2.0 WITH LLVM-exception`**, **`Apache-2.0`**, and **`MIT`** (`LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-APACHE`, `LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.88.0"`, `unsafe_code = "deny"`) 20+ crate WebAssembly and Component Model toolchain (`wasmparser`, `wit-component`, `wasm-smith`, `wat`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **wasm-tools** (`bytecodealliance/wasm-tools`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `bytecodealliance/wasm-tools` | SPDX `Apache-2.0` | release `v1.264.0` | stars `1843` | pushed `2026-12-31` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `wasm-tools` CLI provides `parse`, `print`, `validate`, `component`, `smith`, `mutate`, `shrink`, `compose`, `metadata`, and `strip`. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE extension (powers editor analyzers via library crates). |
| **Web** | Partial | Ships `playground/component` for browser inspection of Wasm components. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,843` stars, `372` forks, `133` open issues, and `22` open PRs on `bytecodealliance/wasm-tools` (`main` branch, HEAD `484760a691` committed `2026-12-29`, pushed `2026-12-31`).
* **Verified releases:** Latest **`v1.264.0`** (`2026-12-02`), after `v1.263.0` (`2026-10-30`), `v1.262.0` (`2026-10-13`), and `v1.261.0` (`2026-10-02`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; **ships root `SECURITY.md`**, `AGENTS.md`, `CODEOWNERS`, and `fuzz/`.

---

## Core Concepts and Technical Mechanisms

* **Component Model & WIT core (`wit-component`, `wit-parser`, `wit-encoder`, `wit-dylib`, `wit-smith`):** Encodes, validates, parses, and fuzzes WebAssembly Interface Types (`WIT`) powering `WASI 0.3` and component plugins.
* **Safe Rust workspace (`unsafe_code = "deny"`, `edition = "2024"`, `rust-version = "1.88.0"`):** Maintains a rolling stable-minus-10 MSRV policy while banning `unsafe` code workspace-wide.
* **Validation and text codecs (`wasmparser`, `wasmprinter`, `wasm-encoder`, `wast`, `wat`, `json-from-wast`):** Parses binary modules, converts `.wat`/`.wasm` cleanly, and drives official Wasm spec test suites.
* **Structure-aware fuzzing (`wasm-smith`, `wasm-mutate`, `wasm-shrink`, `arbitrary 1.5.0`, `fuzz/`):** Generates valid random Wasm binaries, mutates instructions, and shrinks crash reproducers automatically.
* **Non-i32 resource reps & 64-bit components (`#2804`, `v1.264.0`):** Fixes handling of non-i32 resource representations and begins supporting 64-bit component model layouts.
* **Fuzz overflow fix (`#2749`, `v1.262.0`):** Resolves an integer overflow uncovered during continuous fuzzing.
* **Composition and metadata (`wasm-compose`, `wasm-metadata`, `wasm-wave`):** Links multiple components together, inspects custom producer sections, and parses typed WAVE values.
* **Embeddable C API (`c-api/`):** Exposes core parsing and validation routines to non-Rust hosts cleanly.
* **Disclosure and agent governance (`SECURITY.md`, `AGENTS.md`, `binstall` metadata):** Ships first-class security disclosure policy, coding-agent instructions, and multi-platform release packaging.
* **Supersedes archived `cargo-component`:** Combines directly with native `rustc` `wasm32-wasip2` targets and `wit-bindgen` to replace archived `cargo-component`.
* **Why Sharbh uses it as Interop:** Sharbh embeds **`wasmtime`** (`Foundation`) for `WASI 0.3` execution; **`wasm-tools`** serves as the external CLI **`Interop`** toolchain for inspecting, validating, and fuzzing plugin components.

```mermaid
flowchart LR
    Wit["WIT Interfaces + wasm32-wasip2 Binary"] --> WT["wasm-tools CLI (v1.264.0, unsafe denied)"]
    WT --> Comp["wit-component / wasm-compose / validate"]
    WT --> Fuzz["wasm-smith / wasm-mutate / wasm-shrink"]
    Comp --> Runtime["wasmtime Foundation (WASI 0.3 Host)"]
    Sharbh["Sharbh / srx-plugin (Component Interop)"] --> Runtime
```

---

## Release Notes and Feature Evolution

* **`v1.264.0` (`2026-12-02`, `main` `484760a691` `2026-12-29`, `1,843` stars, `Apache-2.0 WITH LLVM-exception` / `Apache-2.0` / `MIT`):** Fixed non-i32 resource `rep`s (`#2804`) and started supporting 64-bit components.
* **Monthly Bytecode Alliance cadence:** Followed `v1.263.0` (`2026-10-30`, `arbitrary 1.5.0` `#2772`), `v1.262.0` (`2026-10-13`, fuzz overflow fix `#2749`), and `v1.261.0` (`2026-10-02`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI subcommands (`validate`, `print`, `parse`, `component new/embed/wit`, `smith`, `compose`, `strip`, `metadata`) and explicit feature flags (`--features wasm-proposals`).
* **Trust scope:** Validates and transforms untrusted `.wasm`/`.wit` binaries safely with `unsafe_code = "deny"` and heavy fuzz coverage; still enforce memory/size caps on huge untrusted inputs.
* **Keybindings:** None; non-interactive CLI and Wasm playground.

---

## Developer Workflow Analysis

1. **Validate plugins before loading:** Run `wasm-tools validate --features all plugin.wasm` inside CI publish pipelines.
2. **Inspect WIT contracts:** Run `wasm-tools component wit plugin.wasm` to audit exported and imported host capabilities.
3. **Replace archived `cargo-component`:** Build with native `rustc --target wasm32-wasip2`, then embed/wrap metadata via `wasm-tools`.
4. **Fuzz Wasm parsers:** Reuse `wasm-smith` and `wasm-shrink` against Sharbh plugin validators.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,843` stars, `372` forks, `133` open issues, and `22` open PRs on `bytecodealliance/wasm-tools` (`Apache-2.0 WITH LLVM-exception` / `Apache-2.0` / `MIT`).
* **Validation throughput:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived CLI binary).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `bytecodealliance/wasm-tools`.
* **Ships root `SECURITY.md`:** Backed by Bytecode Alliance coordinated security disclosure policy.
* **Strict memory safety (`unsafe_code = "deny"`):** Eliminates memory-corruption classes across parsing, encoding, and validation crates.
* **Fast proposal churn:** Monthly `v1.x` / `0.26x` releases require pinned lockfiles (`wasm-tools = 0.264.0`) to keep WIT and `WASI 0.3` compatibility aligned with `wasmtime`.

---

## Architectural Trade-offs and Limitations

* **Modular 20+ crate suite vs. monolith:** Lets consumers pick `wasmparser` or `wit-component` cleanly, yet adds minor version lockstep coupling with `wasmtime`.
* **Safe Rust (`unsafe_code = "deny"`) vs. raw C speed:** Eliminates parser CVEs while keeping near-native validation throughput.
* **CLI `Interop` vs. runtime embedding:** Sharbh keeps CLI subcommands external (`wasm-tools`) while embedding `wasmtime` (`Foundation`) directly.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`LLVM-exc`/`MIT`, `0` GHSAs. | Fast monthly `0.26x` breaking minor churn. |
| `unsafe_code = "deny"`, root `SECURITY.md`, fuzzing. | Version lockstep coupling with `wasmtime`. |

| Opportunities | Threats |
| :--- | :--- |
| Backbone for `WASI 0.3` plugin validation. | Spec churn in 64-bit / async components. |
| Replaces archived `cargo-component` cleanly. | Large untrusted Wasm inputs need size caps. |

* **Strategic takeaway:** Keep **`wasm-tools`** as the primary external WebAssembly/Component Model **`Interop`** CLI supporting Sharbh's **`wasmtime`** (`Foundation`) `WASI 0.3` runtime.

---

## Competitive Positioning and TCO

| Dimension | wasm-tools (`v1.264.0`) | cargo-component (`v0.21.1`) | wasmtime (Foundation) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0 WITH LLVM-exception`** / **`Apache-2.0`** / **`MIT`** | **`Apache-2.0 WITH LLVM-exception`** | **`Apache-2.0 WITH LLVM-exception`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Disqualified`** (archived) | **`Foundation`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Wasm/WIT CLI & validator | Archived cargo wrapper | WASI 0.3 sandbox runtime | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | Runtime-bounded | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` triple-permissive license; slashes plugin ABI debugging and fuzz-reproducer effort.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Validates third-party `WASI 0.3` plugin components and audits exported WIT interfaces before admission.
* **SRE / operator:** Strips debug sections and inspects producer metadata across shipped `.wasm` artifacts in CI.
* **Developer:** Replaces archived `cargo-component` using native `rustc`, `wit-bindgen`, and `wasm-tools` subcommands.
* **Switching costs and lock-in:** Low — standard Wasm binary and WIT text specs remain portable across engines; migration friction is minimal, and churn triggers are limited to `0.26x` API lockstep bumps with `wasmtime`.

---

## STRIDE Threat Model

| Category | Risk in wasm-tools (`v1.264.0`) | Mitigation in Sharbh (`srx` / Plugin Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Forged plugin claims safe WIT imports | Verify signatures (`sigstore-rs`) + `component wit` |
| **Tampering** | Malicious Wasm module triggers validator bug | Pin `v1.264.0+` (`#2749`, `#2804`), `unsafe` denied |
| **Repudiation** | Uninspected plugin deployed to host | Archive `wasm-tools validate` and metadata logs |
| **Information Disclosure** | Debug metadata leaks local source paths | Strip producer/debug sections via `wasm-tools strip` |
| **Denial of Service** | Giant crafted `.wasm` exhausts validator RAM | Enforce strict input byte caps before parsing |
| **Elevation of Privilege** | Over-broad WIT host capability imports | Reject unapproved imports inside `srx-plugin` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wasm-tools` / `wasmtime` version skew | Medium | Medium | Component load/validate failure | CI compatibility test | Bump `wasm-tools` and `wasmtime` together |
| Fuzz overflow edge case (pre-`v1.262.0`) | Low | Low | Validator panic on bad input | Fuzzing / exit code | Pin **`>= v1.264.0`** (`#2749`) |
| Non-i32 resource `rep` bug (`#2804`) | Low | Low | Broken component ABI binding | Integration test | Upgrade to **`v1.264.0+`** |
| Missing size cap on untrusted `.wasm` | Low | Low | Elevated validator memory | Input size check | Reject oversized plugins pre-parse |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | WebAssembly runtime engineers, plugin-platform teams, and compiler authors. |
| **Positioning & Messaging** | Canonical Bytecode Alliance Swiss-army CLI and crate suite for Wasm and Component Model. |
| **Distribution & Acquisition Channels** | Distributed via `bytecodealliance/wasm-tools` (`1,843` stars, `372` forks), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free triple-permissive OSS (`$0`); backed by Bytecode Alliance / Fastly / community. |
| **Sales Motion & Adoption Loop** | Powers `wasmtime`, `jco`, and every major `WASI` toolchain under the hood. |
| **Ecosystem, Partnerships & Moats** | `unsafe_code = "deny"`, `wasm-smith` fuzzing, root `SECURITY.md`, and monthly release velocity. |
| **Retention, Expansion & Risks** | Indispensable Wasm ecosystem core; API churn tracked closely alongside `wasmtime`. |

### Sharbh Counter-GTM Playbook

* **Standard plugin gate:** Validate every Sharbh `WASI 0.3` plugin via `wasm-tools validate` and `component wit` audit.
* **Lockstep pinning:** Keep `wasm-tools` aligned with Sharbh's `wasmtime` (`Foundation`) release wave.
* **Replace archived tooling:** Route all component packaging through `rustc` + `wasm-tools`, never archived `cargo-component`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes wasm-tools Effective Today

* Authoritative Bytecode Alliance **`Apache-2.0 WITH LLVM-exception`**, **`Apache-2.0`**, and **`MIT`** Rust toolkit (`1,843` stars, `372` forks, `v1.264.0`) on Edition 2024 (`rust-version = "1.88.0"`, `unsafe_code = "deny"`), with 20+ crates, `wasm-smith`/`wasm-shrink` fuzzing, `#2804`/`#2749` fixes, root `SECURITY.md`, `AGENTS.md`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Primary Wasm CLI `Interop`:** Audits WIT capability imports, validates components, and fuzz-tests parsers supporting Sharbh's `wasmtime` (`Foundation`) host.
* **Zero `unsafe` validation:** Benefits from strict workspace `unsafe_code = "deny"` and continuous Bytecode Alliance fuzzing.
* **Clean replacement path:** Replaces archived `cargo-component` (`Disqualified`) directly with native `rustc` + `wasm-tools`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Mixing unversioned `wasm-tools` and `wasmtime` minors inside plugin build pipelines.
* Accepting untrusted `.wasm` files without pre-parse byte limits and WIT capability allowlists.
* Retaining deprecated/archived wrapper CLIs (`cargo-component`) past upstream sunset.

---

## Primary Sources

* [bytecodealliance/wasm-tools Repository (Apache-2.0 WITH LLVM-exception / Apache-2.0 / MIT)](https://github.com/bytecodealliance/wasm-tools)
* [wasm-tools `v1.264.0` Release Notes](https://github.com/bytecodealliance/wasm-tools/releases/tag/v1.264.0)
* [wasm-tools SECURITY.md](https://github.com/bytecodealliance/wasm-tools/blob/main/SECURITY.md)

---

## Cross-References

* [cargo-component Dossier](../cargo-component/README.md)
* [dprint Dossier](../dprint/README.md)
* [loom Dossier](../loom/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
