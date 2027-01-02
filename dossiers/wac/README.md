# wac

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [bytecodealliance/wac](https://github.com/bytecodealliance/wac)
* **Access & License:** Open-source permissive, **`Apache-2.0 WITH LLVM-exception`** verified in `Cargo.toml` (GitHub API reports `Apache-2.0`)
* **Language / Stack:** **Rust** (`edition = "2021"`, crate `wac-cli`) WebAssembly Composition (`WAC`) DSL and CLI (`wac-types`, `wac-graph`, `wac-resolver`, `wac-parser`, `wit-parser`, `wit-component`, `wat`, `wasmprinter`, `miette`, optional `warg-client`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **wac** (`bytecodealliance/wac`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `bytecodealliance/wac` | SPDX `Apache-2.0` | release `v0.12.1` | stars `214` | pushed `2026-12-09` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `wac` (`wac-cli`) for encoding, composing, resolving, and decoding WebAssembly Component Model graphs. |
| **TUI** | None | Non-interactive CLI with `miette` diagnostics and optional `indicatif` progress bars. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Markdown language specification (`LANGUAGE.md`) inside repository only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `214` stars, `45` forks, and `34` open issues on `bytecodealliance/wac` (`main` branch, pushed `2026-12-09`).
* **Verified releases:** Latest **`v0.12.1`** (`2026-12-09`), after **`v0.12.0`** (`2026-09-30`), **`v0.11.0`** (`2026-09-08`), **`v0.10.1`** (`2026-06-16`), and **`v0.10.0`** (`2026-04-17`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** Bytecode Alliance project; no root `SECURITY.md` present.

---

## Core Concepts and Technical Mechanisms

* **WebAssembly Composition (`WAC`) DSL:** Declares how separate WebAssembly components instantiate and wire imports/exports together (`LANGUAGE.md`).
* **Modular Bytecode Alliance workspace:** Splits `wac-cli`, `wac-types`, `wac-graph`, `wac-resolver`, and `wac-parser` into reusable Rust crates.
* **WIT and binary tooling integration:** Builds directly on `wit-parser`, `wit-component`, `wat`, and `wasmprinter` to encode/decode Component Model binaries.
* **Static graph verification:** Type-checks composed component interfaces inside `wac-graph` before emitting the final `.wasm` component artifact.
* **Optional Warg registry resolution:** Gates `warg-client` and `warg-protocol` behind optional features so offline builds avoid network registry crates.
* **Rich error diagnostics:** Uses `miette` (`features = ["fancy"]`), `thiserror`, and `owo-colors` to pinpoint interface mismatch locations cleanly.
* **Permissive LLVM-exception license:** `Cargo.toml` specifies **`Apache-2.0 WITH LLVM-exception`**, matching Sharbh's allowlist (`AGENTS.md` Section 1).
* **Active 2026 release cadence:** Shipped five releases in `2026` (`v0.10.0` through `v0.12.1`) keeping pace with `wasm-tools`.
* **`wasm-tools` compatibility snag (`#225`):** Open issue (`2026-12-10`) documents that updating `wasm-tools` past `0.261` breaks `unlocked-dep=` imports.
* **Why Sharbh uses it as Interop:** Sharbh executes sandboxed extensions with `wasmtime` (`Foundation`); **`wac`** serves as an optional **`Interop`** build-time composition tool for multi-component WASI plugins.

```mermaid
flowchart LR
    Comp["Input Wasm Components (.wasm)"] --> Parse["wac-parser + wit-parser"]
    Script["WAC Composition Script (LANGUAGE.md)"] --> Parse
    Parse --> Graph["wac-graph Type Checker"]
    Graph --> Out["Composed WASI Component (.wasm)"]
    Sharbh["Sharbh / wasmtime Sandbox (Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v0.12.1` (`2026-12-09`, `Apache-2.0 WITH LLVM-exception`):** Latest patch release after `v0.12.0` (`2026-09-30`) and `v0.11.0` (`2026-09-08`).
* **Mid-2026 milestones:** Shipped `v0.10.1` (`2026-06-16`) and `v0.10.0` (`2026-04-17`) advancing component graph resolution.
* **Automation roadmap (`#169`):** Open issue tracks adopting trusted publishing for crates.io release automation.

---

## Application Settings, Keybindings, and Configuration Schema

* **Language and CLI surface:** `.wac` composition files follow `LANGUAGE.md`; optional registry features (`warg-client`, `warg-protocol`) control remote package resolution.
* **Trust scope:** Composes untrusted or third-party `.wasm` components statically at build time; verify component digests before wiring capabilities.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Author component modules:** Compile individual language modules with `wit-bindgen` or `cargo-component`.
2. **Write `.wac` composition:** Connect imports and exports explicitly inside a `.wac` file per `LANGUAGE.md`.
3. **Compose offline:** Run `wac` with local component files (omitting `warg-client` network fetches when air-gapped).
4. **Run inside `wasmtime`:** Load and sandbox the composed component inside Sharbh's `WASI 0.3` runtime.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `214` stars, `45` forks, and `34` open issues on `bytecodealliance/wac`.
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Composition latency & output size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **`wasm-tools` version skew (`#225`, open `2026-12-10`):** Updating `wasm-tools` past `0.261` breaks `unlocked-dep=` imports.
* **Target predicate bug (`#170`, open `2025-08-15`):** Tracks fixing the WAC language target validation predicate.
* **Documentation gaps (`#181`, open `2025-10-20`):** Users request clearer end-to-end composition examples.

---

## Architectural Trade-offs and Limitations

* **Build-time static composition vs. dynamic loading:** Produces one self-contained `.wasm` graph cleanly, though dynamic hot-swapping requires host `wasmtime` linking.
* **Rapid pre-1.0 ecosystem coupling:** Upstream `wasm-tools` bumps can break `wac` imports (`#225`).
* **Optional Warg dependency:** Remote registry resolution remains gated as `optional = true` while registry standards evolve.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0 WITH LLVM-exception`**, pure Rust. | `wasm-tools` skew breaks imports (`#225`). |
| Bytecode Alliance governance; `0` GHSAs. | Pre-1.0 (`v0.12.1`); docs gaps (`#181`). |

| Opportunities | Threats |
| :--- | :--- |
| Composes multi-language Sharbh WASI plugins. | Rapid Component Model spec churn. |
| Optional offline mode drops Warg networking. | Target validation bugs (`#170`). |

* **Strategic takeaway:** Keep **`wac`** as an optional build-time **`Interop`** tool for composing multi-component WASI plugins while running execution strictly inside `wasmtime`.

---

## Competitive Positioning and TCO

| Dimension | wac (`v0.12.1`) | wit-bindgen (`v0.64.1`) | uniffi-rs (`v0.33.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0 WITH LLVM-exception`** | **`Apache-2.0 WITH LLVM-exception`** | **`MPL-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Disqualified`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust | Rust | Pure Rust |
| Primary role | Wasm component composer | WIT guest bindings | Mobile/script FFI | Local-first ADE |
| Published GHSAs | `0` | Refer to dossier | `1` (`2026`) | N/A |

* **Operational TCO:** `$0` permissive license; pin compatible `wasm-tools` versions (`<= 0.261` until `#225` closes) during build-time composition.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Wires multi-language WASI components into one verifiable `.wasm` plugin artifact.
* **Security engineer:** Reviews explicit import/export capability wiring statically inside `.wac` files.
* **SRE / operator:** Tracks `wac` and `wasm-tools` version pins to prevent `#225` CI breaks.
* **Developer:** Composes guest components without editing host runtime linker code.
* **Switching costs and lock-in:** Low — output is a standard WebAssembly Component Model binary consumable by any `wasmtime` host.

---

## STRIDE Threat Model

| Category | Risk in wac (`v0.12.1`) | Mitigation in Sharbh (`srx` Sandbox) |
| :--- | :--- | :--- |
| **Spoofing** | Rogue registry component via Warg | Disable Warg; hash local `.wasm` inputs |
| **Tampering** | Interface mismatch via target bug (`#170`) | Validate final component in `wasmtime` |
| **Repudiation** | Missing record of composed input digests | Record SHA-256 of every `.wasm` input |
| **Information Disclosure** | Unintended host import re-exported | Deny unapproved world imports fail-closed |
| **Denial of Service** | Oversized composed binary or fuel loop | Cap component bytes and Wasmtime fuel |
| **Elevation of Privilege** | Over-broad capability passed to child guest | Pass minimal explicit WIT interfaces only |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wasm-tools` bump breaks `wac` (`#225`) | Medium | High | Plugin build failure | CI matrix test | Pin `wasm-tools <= 0.261` |
| Target validation bug (`#170`) | Medium | Low | Invalid interface wiring | `wasmtime` load check | Fix `.wac` imports explicitly |
| Missing end-to-end docs (`#181`) | Low | Medium | Onboarding delay | Internal guide | Document canonical Sharbh template |
| Unverified remote Warg component | High | Low | Malicious plugin code | Hash check | Compose strictly from pinned local files |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | WebAssembly Component Model developers and plugin-host architects. |
| **Positioning & Messaging** | Official Bytecode Alliance DSL and CLI for composing Wasm components statically. |
| **Distribution & Acquisition Channels** | Distributed via crates.io (`wac-cli`) and `bytecodealliance/wac` (`214` stars, `45` forks). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0 WITH LLVM-exception`** OSS (`$0`); Bytecode Alliance backed. |
| **Sales Motion & Adoption Loop** | Natural companion to `wit-bindgen` and `wasmtime` inside WASI `0.2`/`0.3` stacks. |
| **Ecosystem, Partnerships & Moats** | Deep shared AST/encoding infrastructure with `wit-parser` and `wit-component`. |
| **Retention, Expansion & Risks** | Strong standard alignment; pre-1.0 churn (`#225`) reflects rapid WASI evolution. |

### Sharbh Counter-GTM Playbook

* **Offline capability-explicit plugins:** Compose local `.wasm` files with `.wac` and disable optional Warg networking.
* **Host-enforced sandbox:** Validate every composed artifact inside Sharbh's `wasmtime` host with strict fuel and memory caps.
* **Track `wasm-tools` lockstep:** Pin matching `wac` and `wasm-tools` versions together inside plugin build recipes.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes wac Effective Today

* Clean Bytecode Alliance **`Apache-2.0 WITH LLVM-exception`** Rust CLI (`214` stars, `v0.12.1`, `0` GHSAs) composing Wasm components statically with `miette` diagnostics.

### 2. How Sharbh Outperforms or Uses It

* **Optional build-time `Interop`:** Builds multi-component WASI plugins cleanly while leaving runtime isolation to `wasmtime` (`Foundation`).
* **Zero implicit network pulls:** Runs offline over hash-verified local components instead of unverified remote registries.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* `wasm-tools` version skew breaking `unlocked-dep=` imports (`#225`).
* Pre-1.0 target validation predicate bugs (`#170`).
* Sparse newcomer documentation (`#181`).

---

## Primary Sources

* [bytecodealliance/wac Repository (Apache-2.0 WITH LLVM-exception)](https://github.com/bytecodealliance/wac)
* [WAC Language Specification (`LANGUAGE.md`)](https://github.com/bytecodealliance/wac/blob/main/LANGUAGE.md)
* [wac `v0.12.1` Release Notes](https://github.com/bytecodealliance/wac/releases/tag/v0.12.1)
* [Issue `#225`: `wasm-tools` past `0.261` breaks `unlocked-dep=` imports](https://github.com/bytecodealliance/wac/issues/225)

---

## Cross-References

* [wit-bindgen Dossier](../wit-bindgen/README.md)
* [wasm-wasi Dossier](../wasm-wasi/README.md)
* [cargo-component Dossier](../cargo-component/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
