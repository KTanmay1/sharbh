# cargo-modules

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [regexident/cargo-modules](https://github.com/regexident/cargo-modules) ([docs.rs](https://docs.rs/crate/cargo-modules/))
* **Access & License:** Weak copyleft **`MPL-2.0`** (`LICENSE.md`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.98.0"`) module/dependency/orphan graph visualizer pinning 14 `ra_ap_* =0.0.358` `rust-analyzer` crates (`petgraph 0.8.0`, `clap 4.5.7`, `yansi 1.0.1`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **cargo-modules** (`regexident/cargo-modules`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `regexident/cargo-modules` | SPDX `MPL-2.0` | release `v0.28.0` | stars `1302` | pushed `2027-01-01` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo modules` (`structure`, `dependencies`, `orphans`) emitting ASCII trees and Graphviz DOT graphs. |
| **TUI** | None | Static colored terminal tree output (`yansi 1.0.1`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Crate documentation on `docs.rs/crate/cargo-modules/` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,302` stars, `67` forks, `23` open issues, and `7` open PRs on `regexident/cargo-modules` (`main` branch, HEAD `8c0252fb5a` committed `2026-11-15`, pushed `2027-01-01`).
* **Verified releases (tags):** Latest **`v0.28.0`**, after `v0.27.0`, `v0.26.0`, `v0.25.0`, and `v0.24.3`.
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Weak copyleft block (`MPL-2.0`, `LICENSE.md`):** Explicitly excluded by Sharbh's Cargo allowlist (`AGENTS.md` Section 1); zero code, prompt, or crate linkage permitted.
* **Heavy `rust-analyzer` frontend pinning:** Pins 14 exact `ra_ap_* =0.0.358` crates (`ra_ap_base_db`, `ra_ap_cfg`, `ra_ap_hir`, `ra_ap_hir_def`, `ra_ap_hir_ty`, `ra_ap_ide`, `ra_ap_ide_db`, `ra_ap_load-cargo`, `ra_ap_paths`, `ra_ap_proc_macro_api`, `ra_ap_project_model`, `ra_ap_syntax`, `ra_ap_vfs`) plus `ra_ap_text_edit =0.0.241`.
* **Graphviz module/dependency export (`petgraph 0.8.0`):** Models intra-crate visibility, cross-module edges, and cycle checks for architecture reviews.
* **Orphan file detector (`orphans`):** Identifies unreferenced `.rs` modules left orphaned inside `src/` trees.
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.98.0"`):** Steep MSRV driven by pinned `ra_ap_*` snapshots.
* **Explicit security dependency pins (`Cargo.toml`):** Documents direct pins for `memoffset 0.9.1` (`#230`), `thread_local 1.1.8` (`#231`), and `url 2.5.4` (`RUSTSEC-2024-0421`).
* **Renovate dependency automation (`renovate.json`):** Keeps fast-moving `ra_ap_*` versions updated (`pushed 2027-01-01`).
* **Legacy `json 0.12.4` alongside `pulldown-cmark 0.13.0`:** Mixes older serialization crates with modern parsing libraries.
* **No official GitHub Release objects:** Distributed primarily via Git tags (`v0.28.0`) and crates.io.
* **Clean-room Sharbh alternative:** Build Sharbh's native module/architecture graph checker directly inside pure-Rust **`Apache-2.0`** `srx-xtask` using `syn` or `tree-sitter-rust` without `MPL-2.0` or 14 `ra_ap_*` crates.

```mermaid
flowchart LR
    Src["Rust Crate Source Tree"] --> CM["cargo-modules v0.28.0 (14 ra_ap_* Crates)"]
    CM --> Graph["petgraph 0.8.0 Module / Dep Graph"]
    Graph --> Out["Tree View / Orphans / DOT"]
    Sharbh["Sharbh Policy Gate"] --> Block["Disqualified: MPL-2.0 Excluded License"]
```

---

## Release Notes and Feature Evolution

* **`v0.28.0` (`main` `8c0252fb5a` `2026-11-15`, pushed `2027-01-01`, `1,302` stars, `MPL-2.0`):** Pins `ra_ap_* =0.0.358` with `edition = "2024"` and `rust-version = "1.98.0"`.
* **Steady tag progression:** Followed `v0.27.0`, `v0.26.0`, `v0.25.0`, and `v0.24.3`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags parsed via `clap 4.5.7` (`--with-types`, `--with-traits`, `--with-fns`, `--with-externs`, `--layout`).
* **Trust scope:** Excluded from Sharbh builds and runtime dependencies (`Disqualified`, **`MPL-2.0`**); observable UX inspiration only.
* **Keybindings:** Non-interactive CLI output only.

---

## Developer Workflow Analysis

1. **Enforce `Disqualified` `MPL-2.0` gate:** Reject `cargo-modules` code, crate linkage, and templates inside Sharbh's **`Apache-2.0`** workspace.
2. **Study observable UX concepts only:** Replicate `structure`, `dependencies`, and `orphans` architecture reports natively in pure-Rust `srx-xtask`.
3. **Avoid pinning 14 `ra_ap_*` crates:** Keep Sharbh architectural analyzers fast and lightweight via `syn` or `tree-sitter-rust`.
4. **Preserve explicit CVE-pin comments:** Borrow the habit of annotating `Cargo.toml` pins with advisory IDs (`RUSTSEC-2024-0421`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,302` stars, `67` forks, `23` open issues, and `7` open PRs on `regexident/cargo-modules` (`MPL-2.0`).
* **Compile time & RAM overhead:** `Unmeasured` inside the Sharbh benchmark harness (note 14 pinned `ra_ap_*` compiler crates).
* **MSRV:** `rust-version = "1.98.0"`, `edition = "2024"`.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; proactively pins `url 2.5.4` (`RUSTSEC-2024-0421`); **no root `SECURITY.md`**.
* **`MPL-2.0` exclusion:** File-level weak copyleft prevents embedding or copying source into Sharbh's **`Apache-2.0`** repository.
* **Very heavy `ra_ap_*` compile cost:** Pulling 14 `rust-analyzer` crates yields long clean builds and steep `1.98.0` MSRV.
* **Exact `=` version pinning fragility:** `=0.0.358` pins require constant Renovate churn whenever `rust-analyzer` publishes weekly releases.

---

## Architectural Trade-offs and Limitations

* **Full `rust-analyzer` semantic accuracy vs. massive compile weight:** Resolves macro-expanded modules and visibility accurately at the cost of 14 heavy compiler-grade crates.
* **`MPL-2.0` weak copyleft vs. permissive reuse:** Legal policy forbids Sharbh reuse despite zero active CVEs.
* **No interactive graph explorer:** Emits static text trees and raw DOT files needing external Graphviz rendering.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `1,302` stars, `0` GHSAs, `RUSTSEC` pin hygiene. | **`MPL-2.0`** (excluded license); no root `SECURITY.md`. |
| Semantic `ra_ap_*` accuracy; `orphans` detector. | 14 pinned `ra_ap_* =0.0.358` crates; `1.98.0` MSRV. |

| Opportunities | Threats |
| :--- | :--- |
| Inspires native `srx-xtask` module-graph checks. | Weekly `ra_ap_*` API breakages churn maintenance. |
| Highlights value of orphan-file detection in CI. | Slow builds deter casual developer adoption. |

* **Strategic takeaway:** Keep **`cargo-modules`** **`Disqualified`** (**`MPL-2.0`**); build lightweight module-dependency and orphan checks natively inside pure-Rust **`Apache-2.0`** `srx-xtask`.

---

## Competitive Positioning and TCO

| Dimension | cargo-modules (`v0.28.0`) | cargo-outdated (`v0.20.0`) | cargo-sweep (`v0.8.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MPL-2.0`** | **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (14 `ra_ap_*` crates) | Rust (`cargo 0.101.0`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Module/orphan graph CLI | Read-only drift reporter | Target cache cleaner | Local-first ADE |
| Open issues / PRs | `23` / `7` | `72` / `4` | `29` / `0` | N/A |

* **Operational TCO:** Legal review overhead from **`MPL-2.0`** plus heavy weekly `ra_ap_*` upgrade churn make reuse unsuitable for Sharbh.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer:** Visualizes crate module hierarchies and detects orphaned `.rs` files left after refactors.
* **Platform engineer:** Exports dependency graphs (DOT) to enforce clean architectural layering rules.
* **Security engineer:** Audits license compliance (`MPL-2.0` block) and tracks `RUSTSEC-2024-0421` dependency pins.
* **SRE / operator:** Avoids installing slow `1.98.0`-MSRV compiler-grade analyzer tools on lightweight CI runners.
* **Switching costs and lock-in:** Low — pure analysis tool leaving zero runtime artifacts; migration friction is minimal, and churn triggers include **`MPL-2.0`** license blocks and heavy `ra_ap_*` compile times.

---

## STRIDE Threat Model

| Category | Risk in cargo-modules (`v0.28.0`) | Mitigation in Sharbh (`srx` Policy Gate) |
| :--- | :--- | :--- |
| **Spoofing** | Stale DOT output misleads architecture review | Regenerate native `srx-xtask` checks in CI |
| **Tampering** | Accidental `MPL-2.0` source copy into repo | Enforce `cargo deny` & **`Disqualified`** gate |
| **Repudiation** | Missing GitHub Releases obscures binary audit | Keep out of Sharbh build and CI pipelines |
| **Information Disclosure** | None (purely local static analyzer) | Keep private architecture graphs internal |
| **Denial of Service** | 14 `ra_ap_*` crates bloat CI build times | Use fast `tree-sitter-rust` / `syn` in `srx` |
| **Elevation of Privilege** | `ra_ap_proc_macro_api` loads crate macros | Analyze untrusted crates strictly sandboxed |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MPL-2.0` crate/code linked in Sharbh | Critical | Low | License policy violation | `cargo deny` gate | Remove; keep **`Disqualified`** |
| Weekly `ra_ap_*` API breakage | Low | High | Upstream build failure | `renovate.json` / CI | Pin exact release tag |
| Huge RAM/time spike on large workspace | Low | Medium | Slow CI job | Build timer | Build lean native checker |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Monitor crates.io advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust library/app architects inspecting module visibility, cycles, and orphaned files. |
| **Positioning & Messaging** | Semantic `rust-analyzer`-backed module tree and dependency visualizer for Cargo. |
| **Distribution & Acquisition Channels** | Distributed via `regexident/cargo-modules` (`1,302` stars) and crates.io (`v0.28.0`). |
| **Pricing, Packaging & Monetization** | Free **`MPL-2.0`** OSS (`$0`); community-maintained with Renovate automation. |
| **Sales Motion & Adoption Loop** | Popular in Rust architecture blog posts and refactoring checklists. |
| **Ecosystem, Partnerships & Moats** | Deep semantic fidelity from 14 pinned `rust-analyzer` crates (`ra_ap_*`). |
| **Retention, Expansion & Risks** | Solid niche (`1,302` stars); **`MPL-2.0`** and heavy `ra_ap_*` compile cost cap broader embedding. |

### Sharbh Counter-GTM Playbook

* **Zero `MPL-2.0` exposure:** Keep **`cargo-modules`** strictly **`Disqualified`** per `AGENTS.md` Section 1.
* **Lightweight native checker:** Deliver fast module-cycle and orphan-file checks inside **`Apache-2.0`** `srx-xtask` without 14 compiler crates.
* **Adopt CVE-pin comments:** Annotate any transitive security floor pins directly with `RUSTSEC-*` IDs.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-modules Effective Today

* Capable **`MPL-2.0`** Rust visualizer (`1,302` stars, `v0.28.0`, `0` GHSAs) leveraging 14 `rust-analyzer` crates for accurate `structure`, `dependencies`, and `orphans` inspection plus explicit `RUSTSEC-2024-0421` pins.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Excluded from Sharbh source, templates, and crate linkage under **`MPL-2.0`**.
* **Fast clean-room alternative:** Builds lightweight pure-Rust **`Apache-2.0`** architecture checks directly in `srx-xtask` with zero `ra_ap_*` bloat.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Weak copyleft **`MPL-2.0`** licensing incompatible with Sharbh's permissive allowlist.
* Pinning 14 exact `ra_ap_* =0.0.358` crates causing heavy compiles and `1.98.0` MSRV.
* Missing root `SECURITY.md` disclosure file and absent GitHub Release binaries.

---

## Primary Sources

* [regexident/cargo-modules Repository (MPL-2.0)](https://github.com/regexident/cargo-modules)
* [cargo-modules `Cargo.toml`](https://github.com/regexident/cargo-modules/blob/main/Cargo.toml)
* [cargo-modules on docs.rs](https://docs.rs/crate/cargo-modules/)

---

## Cross-References

* [cargo-outdated Dossier](../cargo-outdated/README.md)
* [cargo-geiger Dossier](../cargo-geiger/README.md)
* [cargo-public-api Dossier](../cargo-public-api/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)