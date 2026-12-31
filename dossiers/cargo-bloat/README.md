# cargo-bloat

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [RazrFalcon/cargo-bloat](https://github.com/RazrFalcon/cargo-bloat)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2018"`) binary-size and compile-time analyzer (`binfarce 0.2.1`, `pdb 0.8.0`, `memmap2 0.9`, `pico-args 0.5.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-bloat** (`RazrFalcon/cargo-bloat`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `RazrFalcon/cargo-bloat` | SPDX `MIT` | release `v0.12.1` | stars `2786` | pushed `2024-05-10` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `cargo bloat` subcommand prints ranked function/crate sizes and compile-time breakdowns. |
| **TUI** | None | Static aligned tabular stdout output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web interface. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,786` stars, `60` forks, `21` open issues, and `4` open PRs on `RazrFalcon/cargo-bloat` (`master` branch, HEAD `69ccabda2b` committed and pushed `2024-05-10`).
* **Verified releases / tags:** Latest tag **`v0.12.1`** (`2024-05-10`), after `v0.12.0`, `v0.11.1`, `v0.11.0`, and `v0.10.1` — **dormant since May 2024** (~2.5 years with no commits).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Multi-format binary parser (`binfarce 0.2.1`):** Parses ELF, Mach-O, and PE symbol tables directly without shelling out to `nm` or `objdump`.
* **Windows PDB support (`pdb 0.8.0`):** Reads external `.pdb` debug symbol files to attribute MSVC binary bloat back to Rust crates.
* **Memory-mapped scanning (`memmap2 0.9`):** Maps large compiled binaries directly into virtual memory for fast symbol inspection.
* **Per-crate attribution (`--crates`, `--filter`):** Aggregates `.text` section bytes by originating crate so teams spot heavy dependencies rapidly.
* **Optional regex filtering (`regex 1.3`, feature `regex-filter`):** Narrows ranked function listings to specific module or symbol patterns.
* **Compile-time breakdown (`--time`):** Summarizes per-crate compilation durations alongside binary size reports.
* **Compact release profile (`strip = "debuginfo"`, `lto = "thin"`):** Ships a tiny standalone CLI binary with minimal runtime footprint.
* **Minimal utility dependencies (`pico-args 0.5.0`, `json 0.12`, `multimap 0.10`, `term_size 0.3.1`):** Avoids heavy CLI frameworks like `clap` or `serde`.
* **Dormancy and legacy crate baseline (`edition = "2018"`, `2024-05-10`):** Zero upstream maintenance for ~2.5 years leaves newer Rust symbol/demangling formats unaddressed.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `RazrFalcon/cargo-bloat`.
* **Why Sharbh uses it as Interop:** Sharbh runs **`cargo-bloat`** strictly as an optional read-only external **`Interop`** diagnostic for release binary-size audits.

```mermaid
flowchart LR
    Bin["Compiled Rust Binary (ELF / Mach-O / PE)"] --> Map["memmap2 0.9 + binfarce 0.2.1 / pdb 0.8.0"]
    Map --> Group["Symbol Rank & --crates / --filter"]
    Group --> Out["Stdout Size Table (v0.12.1)"]
    Sharbh["Sharbh / srx-bench (Size Audit Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v0.12.1` (`2024-05-10`, `master` `69ccabda2b`, `2,786` stars, `MIT`):** Version bump release; latest commit in the repository.
* **Dormant maintenance history:** Followed `v0.12.0`, `v0.11.1`, `v0.11.0`, and `v0.10.1` with zero commits after `2024-05-10`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags only (`--release`, `--crates`, `--filter`, `--split-std`, `--time`, `--message-format`, `--target`, `-n`).
* **Trust scope:** Triggers `cargo build` (running workspace `build.rs` scripts and proc-macros) before inspecting the emitted binary; run strictly on trusted repositories.
* **Keybindings:** None; non-interactive CLI tool.

---

## Developer Workflow Analysis

1. **Audit release binary size:** Run `cargo bloat --release --crates` on `srx` and `srxd` release builds.
2. **Spot heavy functions:** Drop `--crates` and pass `-n 30` to inspect top monomorphized functions.
3. **Disable optional regex if unneeded:** Build without `regex-filter` for a smaller helper binary.
4. **Verify parser limits:** Cross-check unusual stripped Mach-O/PE results against native `size` or `llvm-nm` due to upstream dormancy.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,786` stars, `60` forks, `21` open issues, and `4` open PRs on `RazrFalcon/cargo-bloat` (`MIT`).
* **Analysis latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived CLI binary).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `RazrFalcon/cargo-bloat`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Maintenance dormancy (~2.5 years):** No commits since `2024-05-10` leaves outdated dependencies (`json 0.12`, `regex 1.3`, `edition = "2018"`) without active patch releases.
* **Parser fragility on new targets:** Legacy `binfarce 0.2.1` and `pdb 0.8.0` can misreport symbols on newer compiler layouts or stripped artifacts.

---

## Architectural Trade-offs and Limitations

* **Self-contained binary parser vs. LLVM tools:** Zero external `llvm-objdump` dependency, yet drifts behind modern DWARF/Mach-O updates while dormant.
* **Tiny dependency tree vs. legacy crates:** `pico-args 0.5.0` compiles rapidly, while `json 0.12` and `edition = "2018"` lag modern Rust standards.
* **On-demand CLI vs. CI gate:** Works well for manual binary-diet sprints, less reliable as a hard automated CI parser across platforms.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `2,786` stars, `0` GHSAs. | Dormant since `2024-05-10` (~2.5 years). |
| Pure-Rust ELF/Mach-O/PE via `binfarce`, `--crates`. | `edition = "2018"`, outdated `json 0.12`. |

| Opportunities | Threats |
| :--- | :--- |
| Immediate insight into bloated monomorphizations. | New linker/DWARF changes break parsing. |
| Useful benchmark input for `srxd` size budgets. | No root `SECURITY.md` or active maintainer. |

* **Strategic takeaway:** Keep **`cargo-bloat`** strictly as an optional external **`Interop`** size-inspection helper; do not rely on it for critical CI gates while upstream remains dormant.

---

## Competitive Positioning and TCO

| Dimension | cargo-bloat (`v0.12.1`) | flamegraph (`v0.6.15`) | cargo-hack (`v0.6.48`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2018"`) | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Binary size attribution | CPU flamegraph wrapper | Feature/MSRV matrix tool | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` `MIT` license; helps trim release binary footprints and static memory footprint before shipping.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Measures how each new workspace crate increases `srx` and `srxd` binary download sizes.
* **SRE / operator:** Audits stripped container image footprints during edge and minimal-runtime packaging.
* **Developer:** Spots accidental generic monomorphization bloat in seconds via `--crates` and `-n`.
* **Switching costs and lock-in:** Zero — stateless CLI requiring zero checked-in config files; migration friction is zero, and churn triggers include parser breakage on newer Rust toolchains or adopting active LLVM size analyzers (`cargo-binutils`, `bloaty`).

---

## STRIDE Threat Model

| Category | Risk in cargo-bloat (`v0.12.1`) | Mitigation in Sharbh (`srx` / Size Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Altered prebuilt binary from stale release | Build from pinned lockfile or verify source hash |
| **Tampering** | Malformed ELF/PE triggers panic in `binfarce` | Run strictly on trusted local Sharbh builds |
| **Repudiation** | Unrecorded binary size baseline shift | Log binary size bytes alongside commit SHA |
| **Information Disclosure** | Internal symbol paths pasted in public reports | Scrub private path prefixes before publishing |
| **Denial of Service** | Giant debug binary spikes `memmap2` RSS | Limit inspection to release builds with line tables |
| **Elevation of Privilege** | Invokes `cargo build` on untrusted repo | Never run `cargo bloat` on unreviewed PR code |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Dormant parser breaks on new Rust ABI | Low | Medium | Inaccurate size table | Mismatch vs `ls -l` / `size` | Cross-check with `llvm-nm` or `bloaty` |
| Unpatched transitive dep in `v0.12.1` | Low | Medium | Local tool exposure | Advisory monitor | Run offline on trusted builds only |
| Missing `debuginfo` yields opaque symbols | Low | High | Unnamed hex addresses | Output review | Build profiling run with symbols enabled |
| Missing `SECURITY.md` disclosure | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust systems, CLI, embedded, and WebAssembly engineers chasing small binaries. |
| **Positioning & Messaging** | Instant answer to which crate and function dominates a Rust executable's size. |
| **Distribution & Acquisition Channels** | Distributed via `RazrFalcon/cargo-bloat` (`2,786` stars), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); single-author utility by `RazrFalcon`. |
| **Sales Motion & Adoption Loop** | Zero-config `cargo bloat --release --crates` makes it a staple in Rust perf blogs. |
| **Ecosystem, Partnerships & Moats** | Self-contained `binfarce 0.2.1` parser avoids mandatory external binutils installs. |
| **Retention, Expansion & Risks** | Enduring popularity offset by zero upstream activity since `2024-05-10`. |

### Sharbh Counter-GTM Playbook

* **Read-only diagnostic only:** Invoke `cargo-bloat` strictly for ad-hoc size audits rather than mandatory CI gates.
* **Track dormancy:** Monitor `binfarce`/LLVM compatibility; switch to native size checks if modern toolchains diverge.
* **Peer alignment:** Sits beside `flamegraph` and `criterion` in local performance diagnostics.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-bloat Effective Today

* Focused **`MIT`** Rust binary-size analyzer (`2,786` stars, `60` forks, `v0.12.1`) built with `binfarce 0.2.1`, `pdb 0.8.0`, `memmap2 0.9`, and `pico-args 0.5.0`, providing `--crates`, `--filter`, and `--time` with `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Ad-hoc size `Interop`:** Audits `srx` and `srxd` release binaries to protect download size and cold-start budgets without adding workspace deps.
* **Dormancy-aware policy:** Avoids blocking CI merges on a tool frozen since `2024-05-10`.
* **Fallback clarity:** Pairs output checks against native OS `size` tools when verifying release footprints.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Depending on dormant `edition = "2018"` tools for mandatory CI verification gates.
* Shipping legacy unmaintained parsers (`json 0.12`, `binfarce 0.2.1`) inside core runtime paths.
* Missing root `SECURITY.md` disclosure policy in widely installed developer CLIs.

---

## Primary Sources

* [RazrFalcon/cargo-bloat Repository (MIT)](https://github.com/RazrFalcon/cargo-bloat)
* [cargo-bloat `v0.12.1` Tag](https://github.com/RazrFalcon/cargo-bloat/releases/tag/v0.12.1)

---

## Cross-References

* [flamegraph Dossier](../flamegraph/README.md)
* [criterion Dossier](../criterion/README.md)
* [divan Dossier](../divan/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
