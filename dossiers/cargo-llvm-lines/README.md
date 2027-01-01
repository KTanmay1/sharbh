# cargo-llvm-lines

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [dtolnay/cargo-llvm-lines](https://github.com/dtolnay/cargo-llvm-lines)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `rust-version = "1.86"`) LLVM IR generic-instantiation counter (`clap 4`, `regex-lite 0.1`, `rustc-demangle 0.1`, `shlex 2`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-llvm-lines** (`dtolnay/cargo-llvm-lines`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `dtolnay/cargo-llvm-lines` | SPDX `Apache-2.0` | release `0.4.48` | stars `534` | pushed `2026-08-19` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `cargo llvm-lines` subcommand prints ranked LLVM IR line and copy counts per generic function. |
| **TUI** | None | Static aligned terminal table only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `534` stars, `24` forks, `9` open issues, and `0` open PRs on `dtolnay/cargo-llvm-lines` (`master` branch, HEAD `d08bcd4d11` committed and pushed `2026-08-19`).
* **Verified releases:** Latest **`0.4.48`** (`2026-08-19`, adds `-m` short flag), after `0.4.47` (`2026-08-19`, `--keep-going`, `--ignore-rust-version`, repeatable `--features`), `0.4.46` (`2026-05-18`, `shlex v2`), and `0.4.45` (`2025-10-02`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **LLVM IR monomorphization counting:** Passes `--emit=llvm-ir` to `rustc` and tallies IR lines and instantiation counts for every generic function before optimization.
* **Compile-time & binary-bloat root cause:** Complements dormant `cargo-bloat` by exposing heavy generic instantiations that drive slow LLVM codegen as well as large binaries.
* **Minimal dependency footprint (`clap 4`, `clap-cargo 0.19`, `cargo-subcommand-metadata 0.1`, `regex-lite 0.1`, `rustc-demangle 0.1`, `shlex 2`, `tempfile 3.4`, `termcolor 1.4`):** Installs and runs cleanly with zero heavy parsing crates.
* **Stable Rust compatible (`edition = "2021"`, `rust-version = "1.86"`):** Works directly on stable toolchains without requiring nightly `rustc` (unlike `cargo-expand` or `cargo-udeps`).
* **Short manifest flag (`-m`, `0.4.48`):** Adds `-m` shorthand for `--manifest-path` across workspace scripts.
* **Expanded Cargo flag parity (`0.4.47`):** Supports `--keep-going`, `--ignore-rust-version`, and repeatable `--features` flags.
* **Safe argument quoting (`shlex 2`, `0.4.46`):** Migrated command-line argument handling to `shlex v2` cleanly.
* **Symbol demangling (`rustc-demangle 0.1`):** Converts mangled LLVM IR symbols into readable generic Rust signatures for quick refactoring decisions.
* **Crisp `dtolnay` maintenance (`9` open issues, `0` open PRs):** Minimal bug surface and reliable cross-platform builds.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `dtolnay/cargo-llvm-lines`.
* **Why Sharbh uses it as Interop:** **`cargo-llvm-lines`** runs strictly as an optional external profiling **`Interop`** CLI for shrinking workspace compile times and generic codegen bloat.

```mermaid
flowchart LR
    Src["Rust Crate (Generics & Traits)"] --> CLI["cargo llvm-lines (0.4.48)"]
    CLI --> IR["rustc --emit=llvm-ir (Stable 1.86+)"]
    IR --> Count["regex-lite + rustc-demangle Tally"]
    Count --> Table["Ranked IR Lines & Copy Counts"]
    Sharbh["Sharbh / srx-bench (Compile-Time Interop)"] --> Table
```

---

## Release Notes and Feature Evolution

* **`0.4.48` (`2026-08-19`, `master` `d08bcd4d11`, `534` stars, `Apache-2.0` / `MIT`):** Added `-m` short flag for `--manifest-path`.
* **Clean 2025–2026 updates:** Followed `0.4.47` (`2026-08-19`, `--keep-going`, `--ignore-rust-version`, repeatable `--features`), `0.4.46` (`2026-05-18`, `shlex v2`), and `0.4.45` (`2025-10-02`, `clap-cargo 0.18`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`-m`/`--manifest-path`, `--keep-going`, `--ignore-rust-version`, `--features`, `--bin`, `--lib`, `--release`, `--filter`, `--sort`).
* **Trust scope:** Invokes `cargo rustc` (executing workspace `build.rs` and proc-macros); run strictly on trusted repositories.
* **Keybindings:** None; non-interactive CLI subcommand.

---

## Developer Workflow Analysis

1. **Profile slow crate builds:** Run `cargo llvm-lines --lib | head -n 30` against hot Sharbh workspace crates.
2. **Refactor generic hotspots:** Extract non-generic inner functions (`impl Foo` wrappers) where instantiation counts explode.
3. **Compare before/after:** Save stdout tables before and after refactors to confirm reduced LLVM IR lines.
4. **Pair with `cargo-bloat` & `flamegraph`:** Measure pre-opt IR (`cargo-llvm-lines`), binary bytes (`cargo-bloat`), and CPU stacks (`flamegraph`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `534` stars, `24` forks, `9` open issues, and `0` open PRs on `dtolnay/cargo-llvm-lines` (`Apache-2.0` and `MIT`).
* **Analysis wall time:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Rust CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active advisories reported on `dtolnay/cargo-llvm-lines`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Compile-time code execution:** Triggers `build.rs` and proc-macros when compiling target crates to emit LLVM IR.
* **Disk temp overhead:** Unoptimized `--emit=llvm-ir` files for large crates consume substantial temporary disk space inside `tempfile 3.4` directories.

---

## Architectural Trade-offs and Limitations

* **Pre-optimization IR vs. final stripped bytes:** Pinpoints compile-time bottlenecks accurately, though LLVM may inline or eliminate counted functions in final binaries.
* **Tiny `regex-lite` parser vs. full LLVM parser:** Fast and dependency-light, yet tightly coupled to LLVM IR text formatting conventions.
* **Stable Rust compatible vs. nightly tools:** Huge ergonomic win over `cargo-expand` and `cargo-udeps` inside stable `1.92.0+` workspaces.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT`, `0` GHSAs, `0` open PRs. | Pre-opt IR differs from final stripped bytes. |
| Stable Rust `1.86`, tiny `regex-lite` deps. | Large temp `.ll` files; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Active alternative to dormant `cargo-bloat`. | LLVM IR text layout shifts across rustc bumps. |
| Cuts workspace compile times directly. | Runs `build.rs` on untrusted targets. |

* **Strategic takeaway:** Keep **`cargo-llvm-lines`** strictly as an optional local/CI compile-time diagnostic **`Interop`** tool alongside `cargo-bloat` and `flamegraph`.

---

## Competitive Positioning and TCO

| Dimension | cargo-llvm-lines (`0.4.48`) | cargo-bloat (`v0.12.1`) | cargo-expand (`1.0.132`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`MIT`** | **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2018"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | LLVM IR instantiation count | Binary size attribution | Macro expansion viewer | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual permissive license; pays for itself by cutting workspace compilation times.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Shrinks monorepo compile times by spotting over-monomorphized generic functions early.
* **SRE / operator:** Reduces CI runner CPU spend across repeated full workspace builds.
* **Developer:** Verifies inner-function de-genericization wins numerically in seconds on stable Rust.
* **Switching costs and lock-in:** Zero — stateless CLI requiring zero checked-in config files; migration friction is zero, and churn triggers include rare LLVM IR formatting shifts.

---

## STRIDE Threat Model

| Category | Risk in cargo-llvm-lines (`0.4.48`) | Mitigation in Sharbh (`srx` / Bench Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Altered binary from untrusted source | Install from pinned crates.io / verified release |
| **Tampering** | Misleading IR count from stale `target/` | Run clean leaf crate check when benchmarking |
| **Repudiation** | Unrecorded compiler version on before/after | Record `rustc --version` with IR tables |
| **Information Disclosure** | Ambient env read by `build.rs` / proc-macros | Run inside secret-free environment |
| **Denial of Service** | Giant `.ll` IR files fill tmp disk | Run per leaf crate rather than full workspace |
| **Elevation of Privilege** | Untrusted PR executes `build.rs` code | Never profile untrusted PR branches |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Large `.ll` file fills tmp disk | Low | Medium | Failed local diagnostic | Disk full error | Target single leaf crate; clean tmp |
| Misreads pre-opt IR as final size | Low | High | Wrong optimization focus | Cross-check binary size | Confirm with `cargo-bloat` / `size` |
| LLVM IR format shift breaks regex | Low | Low | Missing function rows | Empty/odd output | Upgrade `cargo-llvm-lines` |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust library authors and build-performance engineers tackling slow generic codegen. |
| **Positioning & Messaging** | Minimalist `dtolnay` tool measuring LLVM IR monomorphization cost across Rust crates. |
| **Distribution & Acquisition Channels** | Distributed via `dtolnay/cargo-llvm-lines` (`534` stars), crates.io, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); maintained by `dtolnay`. |
| **Sales Motion & Adoption Loop** | Featured directly inside Rust compile-time optimization case studies (`serde`, `regex`). |
| **Ecosystem, Partnerships & Moats** | Stable-Rust support, tiny dep tree, and trusted `dtolnay` stewardship. |
| **Retention, Expansion & Risks** | Enduring specialized utility; low churn due to near-zero upkeep overhead. |

### Sharbh Counter-GTM Playbook

* **Stable-first profiling:** Use `cargo-llvm-lines` alongside `cargo-bloat` without pulling nightly compiler requirements.
* **Leaf-crate discipline:** Scope IR dumps to one crate at a time to protect disk budgets.
* **Zero workspace dep:** Keep strictly as an external diagnostic CLI.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-llvm-lines Effective Today

* Crisp **`Apache-2.0`** and **`MIT`** diagnostic CLI (`534` stars, `24` forks, `0.4.48`) on Edition 2021 (`rust-version = "1.86"`), with tiny `regex-lite` deps, `-m` (`0.4.48`), `--keep-going`/`--ignore-rust-version` (`0.4.47`), `shlex v2` (`0.4.46`), and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **Compile-time `Interop` lane:** Spots monomorphization bloat in Sharbh's 44-crate workspace with zero runtime cost.
* **Stable MSRV fit:** Runs smoothly on Sharbh's `1.92.0+` stable baseline (unlike nightly `cargo-expand`/`cargo-udeps`).
* **Disk-safe workflow:** Targets leaf crates directly to avoid oversized temp `.ll` outputs.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying solely on pre-optimization IR counts without checking final stripped binary sizes.
* Running unguarded workspace-wide IR dumps on tight developer disks.
* Missing root `SECURITY.md` disclosure file in Cargo diagnostic tooling.

---

## Primary Sources

* [dtolnay/cargo-llvm-lines Repository (Apache-2.0 / MIT)](https://github.com/dtolnay/cargo-llvm-lines)
* [cargo-llvm-lines `0.4.48` Release Notes](https://github.com/dtolnay/cargo-llvm-lines/releases/tag/0.4.48)

---

## Cross-References

* [cargo-bloat Dossier](../cargo-bloat/README.md)
* [cargo-expand Dossier](../cargo-expand/README.md)
* [flamegraph Dossier](../flamegraph/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
