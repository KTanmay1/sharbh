# Tokei

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [XAMPPRocky/tokei](https://github.com/XAMPPRocky/tokei) ([Tokei Site](https://tokei.rs))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENCE-APACHE`) and **`MIT`** (`LICENCE-MIT`) verified directly (GitHub API reports `NOASSERTION` due to British spelling `LICENCE-*`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `rust-version = "1.71"`) fast multi-threaded code-line counter (`aho-corasick 1.1.3`, `grep-searcher 0.1.13`, `ignore 0.4.22`, `crossbeam-channel 0.5.13`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Tokei** (`XAMPPRocky/tokei`, alias `Aaronepower/tokei`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `XAMPPRocky/tokei` | SPDX `Apache-2.0` | release `v15.0.0` | stars `15274` | pushed `2026-09-06` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `tokei` binary counts files, lines, code, comments, and blanks in table/JSON/optional YAML/CBOR output. |
| **TUI** | None | Non-interactive tabular stdout output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE extension. |
| **Web** | None | Landing site/docs only (`tokei.rs`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `15,274` stars, `747` forks, `275` open issues, and `100` open PRs on `XAMPPRocky/tokei` (`master` branch, HEAD `c14f744716` committed and pushed `2026-09-06`; alias `Aaronepower/tokei`).
* **Verified releases:** Latest **`v15.0.0`** (`2026-09-06`, C3 `#1319`, Godot `tscn`), after `v14.0.0` (`2025-12-30`, C++20 modules `#1278`, ArkTS `#1300`), `v13.0.0` (`2025-11-25`, CRLF Markdown fix `#1219`), and `v13.0.0-alpha.9` (`2025-07-28`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `fuzz/`, `Earthfile`, `.tokeignore`, and `tokei.example.toml`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **License verification nuance (`NOASSERTION` -> `Apache-2.0` and `MIT`):** GitHub SPDX detection reports `NOASSERTION` due to British filenames `LICENCE-APACHE` and `LICENCE-MIT`; direct inspection confirms dual **`Apache-2.0`** and **`MIT`** permission.
* **High-speed parallel scanning (`ignore 0.4.22`, `crossbeam-channel 0.5.13`, `grep-searcher 0.1.13`, `aho-corasick 1.1.3`):** Walks large repositories respecting `.gitignore`/`.tokeignore` across CPU cores rapidly.
* **Build-time language registry (`languages.json`, `tera 1.20.0`, `json5 0.4.1`, `build.rs`):** Generates compiled Rust language rules from declarative JSON definitions rather than interpreting regexes dynamically.
* **Encoding normalization (`encoding_rs_io 0.1.7`):** Reads mixed encodings cleanly without aborting whole-repo counts on legacy source files.
* **Recent `v15.0.0` language additions (`#1319`, `2026-09-06`):** Adds C3 programming language (`#1319`) and Godot TextScene (`tscn`) recognition.
* **Recent `v14.0.0` and `v13.0.0` updates (`#1278`, `#1300`, `#1219`):** Adds C++20 modules (`#1278`), ArkTS (`#1300`), and CRLF Markdown line-ending fixes (`#1219`).
* **Optional output feature caveat (`cbor`/`yaml`):** Optional `serde_cbor` and `serde_yaml` features depend on archived upstream crates; keep default `cli` feature only.
* **Compact release binary settings (`lto = "thin"`, `panic = "abort"`):** Produces fast standalone binaries with low startup latency (`rust-version = "1.71"`).
* **Fuzzing and packaging (`fuzz/`, `arbitrary 1.3.2`, `Earthfile`):** Fuzz-tests language comment/string state machines against malformed inputs.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `XAMPPRocky/tokei`.
* **Why Sharbh uses it as Interop:** **`Tokei`** stays strictly an optional external repo-metrics **`Interop`** CLI; Sharbh tracks doc/spec counts natively via `srx-docgen`.

```mermaid
flowchart LR
    Repo["Source Tree (.gitignore / .tokeignore)"] --> Walk["ignore 0.4.22 + crossbeam-channel"]
    Walk --> Scan["aho-corasick / grep-searcher (v15.0.0)"]
    Lang["languages.json -> tera Codegen"] --> Scan
    Scan --> Out["Table / JSON Output (default cli)"]
    Sharbh["Sharbh / srx-metrics (Optional Audit Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v15.0.0` (`2026-09-06`, `master` `c14f744716`, `15,274` stars, `Apache-2.0` / `MIT`):** Added C3 language support (`#1319`) and Godot TextScene (`tscn`) counting.
* **Annual major cadence:** Followed `v14.0.0` (`2025-12-30`, C++20 modules `#1278`, ArkTS `#1300`), `v13.0.0` (`2025-11-25`, CRLF Markdown `#1219`), and `v13.0.0-alpha.9` (`2025-07-28`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `tokei.toml` (`tokei.example.toml`), `.tokeignore`, and CLI flags (`--output json`, `--sort`, `--types`, `--exclude`, `--files`, `--compact`, `--num-format`).
* **Trust scope:** Read-only directory traversal and text scanning; performs zero network requests and runs no repository scripts.
* **Keybindings:** None; non-interactive CLI tool.

---

## Developer Workflow Analysis

1. **Count repository lines fast:** Run `tokei --exclude target` for quick language/comment/blank snapshots.
2. **Stick to JSON output:** Use `--output json` instead of archived optional `serde_yaml`/`serde_cbor` formats.
3. **Verify license metadata:** Record **`Apache-2.0`** and **`MIT`** from `LICENCE-*` files despite GitHub's `NOASSERTION` report.
4. **Ignore generated artifacts:** Add generated doc/cache folders to `.tokeignore` for accurate code metrics.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `15,274` stars, `747` forks, `275` open issues, and `100` open PRs on `XAMPPRocky/tokei` (`Apache-2.0` and `MIT`).
* **Scan throughput:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Rust CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `XAMPPRocky/tokei`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Archived optional serialization crates:** Opt-in `yaml` (`serde_yaml`) and `cbor` (`serde_cbor`) features pull unmaintained upstream crates.
* **Backlog & SPDX metadata quirks:** `275` open issues, `100` open PRs, and British `LICENCE-*` filenames triggering `NOASSERTION` in automated scanners.

---

## Architectural Trade-offs and Limitations

* **Compiled `tera` language rules vs. runtime config:** Extremely fast startup and scanning, yet adding new custom languages requires recompiling `languages.json`.
* **Pure-Rust SLOC counter vs. AST metrics:** Reports lines, comments, and blanks accurately across hundreds of languages, without cyclomatic complexity or AST semantics.
* **External `Interop` vs. embedded crate:** Keeps `tokei`'s optional `serde_yaml`/`serde_cbor` and `tera` build deps out of Sharbh's workspace.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `15,274` stars, `0` GHSAs. | British `LICENCE-*` trips `NOASSERTION`. |
| Blazing fast, `fuzz/`, `1.71` MSRV, C3/ArkTS. | Optional `serde_yaml`/`serde_cbor` archived. |

| Opportunities | Threats |
| :--- | :--- |
| Clean replacement for slow Perl `cloc`. | `275` issues / `100` PRs triage backlog. |
| Useful repo-size telemetry during audits. | Missing root `SECURITY.md` policy file. |

* **Strategic takeaway:** Keep **`Tokei`** strictly as an optional external **`Interop`** SLOC utility running the default `cli` feature (avoiding archived `yaml`/`cbor` features).

---

## Competitive Positioning and TCO

| Dimension | Tokei (`v15.0.0`) | typos (`v1.53.0`) | lychee (`lychee-v0.25.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Rust (`resolver = "2"`) | Pure Rust |
| Primary role | Multi-thread SLOC counter | Source spell checker | Async link checker | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; replaces legacy Perl `cloc` with a single fast Rust binary.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Measures language distribution and growth across monorepo waves in CI reports.
* **SRE / operator:** Audits vendored/generated footprint spikes during release readiness reviews.
* **Developer:** Checks code-vs-comment ratios locally in milliseconds with zero configuration.
* **Switching costs and lock-in:** Zero — stateless CLI outputting plain tables or JSON; migration friction is zero, and churn triggers include archived optional features or needing AST complexity tools.

---

## STRIDE Threat Model

| Category | Risk in Tokei (`v15.0.0`) | Mitigation in Sharbh (`srx` / Metrics Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Transferred slug (`Aaronepower/tokei`) / `NOASSERTION` | Track `XAMPPRocky/tokei`; record `LICENCE-*` |
| **Tampering** | Crafted input crashes comment lexer | Fuzz-checked upstream; run read-only |
| **Repudiation** | Unversioned SLOC counts shift across releases | Pin `tokei v15.0.0` alongside metrics |
| **Information Disclosure** | File counts leak private repo layout | Share aggregate counts only when public |
| **Denial of Service** | Massive binary/generated tree slows scan | Exclude `target/` and caches in `.tokeignore` |
| **Elevation of Privilege** | Archived `serde_yaml`/`serde_cbor` flaw | Disable optional `yaml`/`cbor` features |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Archived `serde_yaml`/`serde_cbor` dep | Low | Medium | Unpatched optional parser | `cargo-audit` / review | Build with default `cli` feature only |
| SBOM scanner flags `NOASSERTION` | Low | High | False-positive license alert | Manual `LICENCE-*` check | Record verified **`Apache-2.0`** / **`MIT`** |
| Huge generated dir skews counts | Low | High | Misleading LOC metric | `.tokeignore` check | Exclude generated/cache paths |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Developers, OSS maintainers, and engineering managers measuring repository composition. |
| **Positioning & Messaging** | Ultra-fast pure-Rust replacement for `cloc` and `scc`-style code counters. |
| **Distribution & Acquisition Channels** | Distributed via `XAMPPRocky/tokei` (`15,274` stars), crates.io, Homebrew, and `tokei.rs`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Instant speed shock vs. Perl `cloc` drives ubiquitous local developer adoption. |
| **Ecosystem, Partnerships & Moats** | Huge `languages.json` catalog, `ignore` crate reuse, and `15k+` star mindshare. |
| **Retention, Expansion & Risks** | Dominant Rust CLI; main upkeep risk is backlog size and archived optional serde crates. |

### Sharbh Counter-GTM Playbook

* **Default feature hygiene:** Stick to `cli` + JSON output; skip archived `yaml` (`serde_yaml`) and `cbor` (`serde_cbor`).
* **Native doc metrics:** Rely on `srx-docgen` for Sharbh's canonical dossier/ADR/spec counts.
* **Alias hygiene:** Record `Aaronepower/tokei` -> `XAMPPRocky/tokei` inside `dossiers/sources.md`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Tokei Effective Today

* Iconic **`Apache-2.0`** and **`MIT`** Rust code counter (`15,274` stars, `747` forks, `v15.0.0`) on Edition 2021 (`rust-version = "1.71"`), powered by `ignore 0.4.22`, `aho-corasick 1.1.3`, `grep-searcher 0.1.13`, `tera` codegen, `fuzz/`, C3 (`#1319`), ArkTS (`#1300`), CRLF fixes (`#1219`), and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **External metrics `Interop`:** Provides fast read-only language counts while `srx-docgen` owns canonical Sharbh doc ledgers.
* **License-truth verification:** Documents **`Apache-2.0`** and **`MIT`** directly from `LICENCE-APACHE` and `LICENCE-MIT` despite GitHub's `NOASSERTION` quirk.
* **Feature hygiene:** Avoids archived optional `serde_yaml`/`serde_cbor` serialization paths.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Enabling archived optional dependencies (`serde_yaml`, `serde_cbor`) inside CLI builds.
* Using British `LICENCE-*` filenames that confuse automated SPDX scanners (`NOASSERTION`).
* Missing root `SECURITY.md` disclosure file in `15k+` star Rust developer utilities.

---

## Primary Sources

* [XAMPPRocky/tokei Repository (Apache-2.0 / MIT)](https://github.com/XAMPPRocky/tokei)
* [Tokei `v15.0.0` Release Notes](https://github.com/XAMPPRocky/tokei/releases/tag/v15.0.0)
* [Tokei Site](https://tokei.rs)

---

## Cross-References

* [typos Dossier](../typos/README.md)
* [lychee Dossier](../lychee/README.md)
* [cargo-machete Dossier](../cargo-machete/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
