# cargo-component

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [bytecodealliance/cargo-component](https://github.com/bytecodealliance/cargo-component) *(Archived `2026-12-15`)*
* **Access & License:** Open-source permissive, **`Apache-2.0 WITH LLVM-exception`** (`LICENSE`) — **archived and unmaintained**
* **Language / Stack:** **Rust** (`edition = "2021"`) archived Cargo subcommand for WebAssembly components (`cargo-component-core`, `wit-component`, `git2`, `p256`, `tokio`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **cargo-component** (`bytecodealliance/cargo-component`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `bytecodealliance/cargo-component` | SPDX `Apache-2.0` | release `v0.21.1` | stars `595` | pushed `2026-12-15` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Legacy `cargo component` subcommand; repository archived and unmaintained as of `2026-12-15`. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Archived documentation only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `595` stars, `69` forks, `57` open issues, and `3` open PRs on `bytecodealliance/cargo-component` (`main` branch, HEAD `b8170b1d55` committed and pushed `2026-12-15`, **`archived: true`**).
* **Verified releases:** Latest **`v0.21.1`** (`2025-04-07`, `parse_arg 0.1.4` `#381`), after `v0.21.0` (`2025-04-07`), `v0.20.0` (`2025-01-07`), and `v0.19.0` (`2024-11-15`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; **no root `SECURITY.md`**, and README displays `cargo component is no longer maintained`.

---

## Core Concepts and Technical Mechanisms

* **Formal upstream archival (`archived: true`, `2026-12-15`):** Bytecode Alliance explicitly archived the repository with a top-level caution declaring `cargo component` unmaintained.
* **Legacy component wrapper (`cargo-component-core`, `wit-component`, `wit-parser`):** Wrapped Cargo builds to embed `WIT` metadata and adapt preview1 modules into Wasm components.
* **Adapter bundling (`wasi-preview1-component-adapter-provider`, `wit-bindgen-rust`):** Injected WASI preview1 adapter binaries automatically before native `wasm32-wasip2` targets matured.
* **C/native git dependency (`git2`):** Links `libgit2` via `git2` rather than pure-Rust `gix`, pulling C build dependencies into Cargo toolchains.
* **Registry publishing stack (`wasm-pkg-client`, `p256`, `rand_core`, `rpassword`, `tokio`):** Handled early OCI/Warg registry downloads and signing flows for Wasm components.
* **Manifest rewriting (`toml_edit`, `cargo_metadata`, `cargo-config2`):** Parsed and updated `[package.metadata.component]` tables inside `Cargo.toml`.
* **Last `v0.21.x` updates (`#381`, `wasm-tools 0.255.0`):** Bumped `parse_arg 0.1.4` (`v0.21.1`) and added Rust 2024 compatibility (`v0.21.0`) before entering sunset.
* **Cross-build configuration (`Cross.toml`, `build.rs`):** Ships container cross-compilation hints targeting prebuilt release archives.
* **Stagnant dependency risk (`wasm-tools 0.255.0` vs. `v1.264.0`):** Frozen well behind active `wasm-tools` (`v1.264.0`) and `WASI 0.3` component evolution.
* **License note (`Apache-2.0 WITH LLVM-exception`):** Permissively licensed, yet excluded strictly under Sharbh's archived-status disqualification rule.
* **Why Sharbh disqualifies it:** Sharbh excludes archived **`cargo-component`** and builds plugins directly with native **`rustc` `wasm32-wasip2`**, `wit-bindgen`, and active **`wasm-tools`**.

```mermaid
flowchart LR
    Legacy["cargo-component v0.21.1 (Archived 2026-12-15)"] -.->|"Disqualified: Unmaintained"| X["Excluded from Sharbh"]
    Modern["rustc --target wasm32-wasip2 + wit-bindgen"] --> WT["wasm-tools v1.264.0 (Interop)"]
    WT --> Host["wasmtime Foundation (WASI 0.3)"]
    Sharbh["Sharbh / srx-plugin"] --> Host
```

---

## Release Notes and Feature Evolution

* **`v0.21.1` (`2025-04-07`, `main` `b8170b1d55` archived `2026-12-15`, `595` stars, `Apache-2.0 WITH LLVM-exception`):** Fixed `parse_arg 0.1.4` semver constraint (`#381`).
* **Final release cluster:** Followed `v0.21.0` (`2025-04-07`, Rust 2024 + `wasm-tools 0.255.0`), `v0.20.0` (`2025-01-07`, `#346`), and `v0.19.0` (`2024-11-15`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Legacy `[package.metadata.component]` tables inside `Cargo.toml` and `wit/` directories.
* **Trust scope:** Archived tooling no longer receives security patches for `git2`, `p256`, `wasm-pkg-client`, or `wasmparser` dependencies.
* **Keybindings:** None; archived CLI subcommand.

---

## Developer Workflow Analysis

1. **Do not adopt for new work:** Skip `cargo-component` across all Sharbh documentation, templates, and CI workflows.
2. **Migrate to native `rustc`:** Compile plugins with `cargo build --target wasm32-wasip2` using `wit-bindgen`.
3. **Validate with `wasm-tools`:** Inspect and verify emitted components using active `wasm-tools` (`v1.264.0+`).
4. **Drop `git2` toolchains:** Remove archived wrapper installs that pull unpatched `git2` C dependencies.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `595` stars, `69` forks, `57` open issues, and `3` open PRs on archived `bytecodealliance/cargo-component`.
* **Build latency:** `Unmeasured` (disqualified archived tool).
* **Idle RSS:** `Unmeasured` (disqualified archived tool).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero advisories published before archival; no future patches will land.
* **Archived and unmaintained (`2026-12-15`):** README caution explicitly marks `cargo component` no longer maintained (`57` open issues frozen).
* **Missing root `SECURITY.md`:** Lacks a vulnerability disclosure file in the repository root.
* **Frozen dependency risk (`git2`, `wasm-tools 0.255.0`):** Carries aging C-linked `git2` and stale Wasm parsing dependencies with no active maintainer triage.

---

## Architectural Trade-offs and Limitations

* **Early wrapper convenience vs. native Cargo targets:** Helped bootstrap Component Model adoption before `wasm32-wasip2` shipped directly in `rustc`, then became redundant.
* **C-linked `git2` vs. pure-Rust `gix`:** Added native build friction incompatible with Sharbh's pure-Rust toolchain preference.
* **Archived status vs. active `wasm-tools`:** Cannot track `WASI 0.3` or 64-bit component evolution.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0 WITH LLVM-exception`**, clear lineage. | **Archived `2026-12-15`**, zero future fixes. |
| Pioneered early WIT component Cargo UX. | Links `git2`, stuck on `wasm-tools 0.255.0`. |

| Opportunities | Threats |
| :--- | :--- |
| Clean migration lesson for `wasm32-wasip2`. | Unpatched transitive CVEs in frozen binary. |
| Guides plugin docs toward active `wasm-tools`. | Stale tutorials keep recommending it. |

* **Strategic takeaway:** Keep **`cargo-component`** strictly **`Disqualified`** due to upstream archival (`2026-12-15`), directing all plugin builds to native `rustc` + `wit-bindgen` + **`wasm-tools`**.

---

## Competitive Positioning and TCO

| Dimension | cargo-component (`v0.21.1`) | wasm-tools (`v1.264.0`) | wasmtime (Foundation) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0 WITH LLVM-exception`** | **`Apache-2.0 WITH LLVM-exception`** / **`Apache-2.0`** / **`MIT`** | **`Apache-2.0 WITH LLVM-exception`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** (archived) | **`Interop`** | **`Foundation`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Archived cargo wrapper | Wasm/WIT CLI & validator | WASI 0.3 sandbox runtime | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | Runtime-bounded | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** Zero license fee, yet unacceptable maintenance and security risk from running archived software.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Needs an actively patched Wasm component build pipeline supporting `WASI 0.3` and `wasmtime` lockstep updates.
* **SRE / operator:** Eliminates archived binaries and unpatched `git2` transitive dependencies from CI container images.
* **Developer:** Migrates old `[package.metadata.component]` crates cleanly onto native `rustc` `wasm32-wasip2`.
* **Switching costs and lock-in:** Low — WIT files and Rust sources stay unchanged; migration friction requires small `Cargo.toml` and build-script updates, and the primary churn trigger is the official `2026-12-15` archival notice.

---

## STRIDE Threat Model

| Category | Risk in cargo-component (`v0.21.1`) | Mitigation in Sharbh (`srx` / Plugin Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Stale registry downloads via archived client | Use active `wasm-tools` / `sigstore-rs` verification |
| **Tampering** | Unpatched `git2` or `wasm-tools 0.255.0` flaw | Ban archived `cargo-component` in CI images |
| **Repudiation** | Unreproducible legacy adapter builds | Use native `rustc` `wasm32-wasip2` toolchains |
| **Information Disclosure** | Frozen `rpassword`/`p256` handling bugs | Keep signing/auth on maintained crates only |
| **Denial of Service** | Stale `wasmparser` panics on modern components | Validate with active `wasm-tools v1.264.0+` |
| **Elevation of Privilege** | Outdated adapter injects wrong WIT contract | Enforce strict host capability allowlist in `srx-plugin` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpatched CVE in archived deps | High | Medium | CI runner compromise | Dep audit / archival check | Remove `cargo-component`; use `wasm-tools` |
| Incompatible with `WASI 0.3` / `wasmtime` | Medium | High | Broken plugin build | Build/load error | Switch to `rustc --target wasm32-wasip2` |
| Stale tutorial pulls archived crate | Low | Medium | Wasted setup time | Dossier / doc check | Point docs to `wasm-tools` dossier |
| Missing root `SECURITY.md` | Low | Low | No disclosure channel | Repo hygiene check | Do not deploy archived project |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Historical target: Rust developers authoring early Wasm Component Model libraries. |
| **Positioning & Messaging** | Officially sunset (`no longer maintained`) after bridging early `WASI` preview2 UX. |
| **Distribution & Acquisition Channels** | Archived at `bytecodealliance/cargo-component` (`595` stars); old blog posts still link here. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0 WITH LLVM-exception`** OSS (`$0`), archived permanently. |
| **Sales Motion & Adoption Loop** | Superseded organically as `rustc` absorbed `wasm32-wasip2` directly. |
| **Ecosystem, Partnerships & Moats** | Alumni of Bytecode Alliance; active investment moved to `wasm-tools` and `wit-bindgen`. |
| **Retention, Expansion & Risks** | Zero forward roadmap (`archived: true`); migration away is mandatory. |

### Sharbh Counter-GTM Playbook

* **Active-tooling rule:** Ban archived `cargo-component` from Sharbh templates, docs, and CI images.
* **Native toolchain path:** Compile Wasm plugins directly via `rustc` `wasm32-wasip2` + `wit-bindgen` + `wasm-tools`.
* **Freshness hygiene:** Record upstream archival dates explicitly in dossier metadata.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-component Effective Today

* Historically valuable **`Apache-2.0 WITH LLVM-exception`** wrapper (`595` stars, `69` forks, final `v0.21.1`) that proved Rust Component Model ergonomics before native `rustc` `wasm32-wasip2` matured — now **archived (`2026-12-15`)**.

### 2. How Sharbh Outperforms or Uses It

* **Excluded (`Disqualified`):** Sharbh forbids installing, wrapping, or linking archived `cargo-component`.
* **Modern active stack:** Builds `WASI 0.3` plugins using native `rustc`, `wit-bindgen`, `wasm-tools` (`v1.264.0`), and `wasmtime` (`Foundation`).
* **Pure-Rust hygiene:** Eliminates the C-linked `git2` dependency carried inside the archived wrapper.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying on archived, unmaintained CLI wrappers carrying frozen `git2` and `wasm-tools 0.255.0` dependencies.
* Duplicating build features that belong natively inside `rustc` and `wasm-tools`.
* Missing root `SECURITY.md` disclosure policy inside supply-chain build wrappers.

---

## Primary Sources

* [bytecodealliance/cargo-component Repository (Archived, Apache-2.0 WITH LLVM-exception)](https://github.com/bytecodealliance/cargo-component)
* [cargo-component `v0.21.1` Release Notes](https://github.com/bytecodealliance/cargo-component/releases/tag/v0.21.1)

---

## Cross-References

* [wasm-tools Dossier](../wasm-tools/README.md)
* [cross Dossier](../cross/README.md)
* [dprint Dossier](../dprint/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
