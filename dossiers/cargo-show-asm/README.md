# cargo-show-asm

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [pacak/cargo-show-asm](https://github.com/pacak/cargo-show-asm)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.88"`) assembly/MIR/LLVM-IR inspector (`cargo-asm`, `bpaf 0.9.26`, `cargo_metadata 0.23.1`, `nom 8`, `rustc-demangle 0.1`, optional `disasm` via `capstone 0.14`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-show-asm** (`pacak/cargo-show-asm`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `pacak/cargo-show-asm` | SPDX `Apache-2.0` | release `0.2.65` | stars `1005` | pushed `2026-12-07` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo-asm` subcommand displaying assembly, LLVM IR, LLVM MCA, and MIR for Rust functions. |
| **TUI** | None | Static ANSI-colored terminal output (`owo-colors 4`, `supports-color 3.0`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,005` stars, `51` forks, `34` open issues, and `6` open PRs on `pacak/cargo-show-asm` (`master` branch, HEAD `5c0b140c00` committed `2026-11-11`, pushed `2026-12-07`).
* **Verified releases (tags/Changelog):** Latest **`0.2.65`** (`2026-11-11`, `rep;movsq` `#499` + cargo `#13672` workaround), after `0.2.64` (`2026-10-21`), `0.2.63` (`2026-09-11`, `--rust` + `--disasm` `#490`/`#492`, workspace crate picker `#494`), and `0.2.62` (`2026-06-26`, `#481`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Multi-layer codegen inspection (`cargo-asm`):** Extracts demangled native assembly, LLVM IR, and MIR directly from Cargo build artifacts without manually invoking `rustc --emit`.
* **Optional disassembly engine (`disasm` feature):** Enables `addr2line 0.27`, `gimli 0.34`, `object 0.40`, `ar 0.9`, and `capstone 0.14` to inspect linked binaries with interleaved `--rust` source (`0.2.63`, `#490`/`#492`).
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.88"`):** Maintains clean workspace lints (`if_not_else`, `items_after_statements`, `wildcard_imports`).
* **Fast parser stack (`nom 8`, `line-span 0.1`, `regex 1`, `rustc-demangle 0.1`):** Filters giant assembly dumps quickly to display only the requested generic or monomorphized symbol.
* **Ergonomic CLI flags (`bpaf 0.9.26`):** Supports shell autocompletion, bright/dull color feature toggles (`bright-color`, `dull-color`), and workspace package selection (`#494`).
* **Cargo bug workarounds (`0.2.65`, `0.2.64`, cargo `#13672`):** Repeatedly patches invocation logic around upstream Cargo emission edge cases (`0.2.61` `#478` switched to `id.repr`).
* **x86 syntax edge handling (`0.2.65`, `#499`):** Parses semicolon-delimited instructions such as `rep;movsq` cleanly during filtering.
* **Improved symbol matching (`0.2.62`, `#481`):** Reduces ambiguity when inspecting overloaded trait impls or closure symbols.
* **Strict developer-tool boundary:** Pulls C-backed `capstone 0.14` only when the optional `disasm` feature is compiled.
* **Zero runtime footprint:** Strictly an offline performance/codegen diagnostic CLI; never linked into target applications.
* **Why Sharbh uses it as Interop:** Sharbh optimizes hot terminal, CRDT, and parser loops in pure Rust; **`cargo-show-asm`** serves strictly as a dev-only **`Interop`** inspector alongside `cargo-llvm-lines` and `criterion`.

```mermaid
flowchart LR
    Src["Rust Hot Path / Crate"] --> Cargo["cargo asm (0.2.65, bpaf 0.9.26)"]
    Cargo --> Emit["rustc Emit (.s / .ll / .mir)"]
    Emit --> Parse["nom 8 + rustc-demangle 0.1"]
    Emit --> Dis["Optional disasm (capstone 0.14 + gimli 0.34)"]
    Parse --> Out["Filtered Asm / IR / --rust View"]
    Dis --> Out
    Sharbh["Sharbh / srx-perf (Dev Interop)"] --> Cargo
```

---

## Release Notes and Feature Evolution

* **`0.2.65` (`2026-11-11`, `master` `5c0b140c00`, pushed `2026-12-07`, `1,005` stars, `Apache-2.0` / `MIT`):** Added `rep;movsq` parsing (`#499`) and another workaround for upstream `rust-lang/cargo#13672`.
* **2026 progression:** Followed `0.2.64` (`2026-10-21`), `0.2.63` (`2026-09-11`, `--rust` with `--disasm` `#490`/`#492` + cwd workspace crate picker `#494`), `0.2.62` (`2026-06-26`, `#481`), and `0.2.61` (`2026-06-10`, `id.repr` `#478`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags parsed via `bpaf 0.9.26`, feature flags (`disasm`, `bright-color`, `dull-color`, `_unstable`), and `Cargo.toml` package metadata.
* **Trust scope:** Developer-local diagnostic binary only; note default features include `_unstable` (`cargo_metadata/unstable`).
* **Keybindings:** Non-interactive CLI output only.

---

## Developer Workflow Analysis

1. **Audit hot loops:** Run `cargo asm --release <fn>` on SIMD/parser/terminal routines to confirm inlining and zero stray panics.
2. **Pair with `cargo-llvm-lines`:** Use `cargo-llvm-lines` to spot bloated generics, then inspect exact instructions with `cargo-show-asm`.
3. **Toggle `disasm` only when needed:** Keep default installs pure Rust and opt into `capstone 0.14` disassembly only for linked ELF/Mach-O binaries.
4. **Expect Cargo-version sensitivity:** Pin compatible `0.2.65+` builds when upgrading nightly/stable Cargo due to `#13672` churn.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,005` stars, `51` forks, `34` open issues, and `6` open PRs on `pacak/cargo-show-asm` (`Apache-2.0` and `MIT`).
* **Inspection latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Rust baseline:** `edition = "2024"`, `rust-version = "1.88"`.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Upstream Cargo fragility:** Relies on `cargo_metadata/unstable` via default `_unstable` feature and repeated workarounds for `rust-lang/cargo#13672`.
* **Optional C disassembler:** Enabling `disasm` compiles C-backed `capstone 0.14`, expanding native attack surface on untrusted object files.
* **No official GitHub Release objects:** Releases are distributed via Git tags, `Changelog.md`, and crates.io rather than GitHub Release tarballs.

---

## Architectural Trade-offs and Limitations

* **Zero-setup local asm inspection vs. Compiler Explorer:** Runs fully offline on real workspace dependencies, though lacks Godbolt's multi-compiler comparison UI.
* **Feature-gated `capstone` vs. pure-Rust defaults:** Keeps base installs lightweight while still supporting linked-binary disassembly on demand.
* **Unstable Cargo metadata coupling:** Tight coupling to Cargo output flags causes maintenance patches (`0.2.64`, `0.2.65`) after toolchain updates.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `1,005` stars, `0` GHSAs. | Relies on `cargo_metadata/unstable` & `#13672` fixes. |
| Offline asm/IR/MIR + optional `--disasm`. | Optional `capstone` C dep; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Fast codegen audits for `srx` hot paths. | Upstream Cargo changes breaking CLI flags. |
| Interleaved `--rust` + `--disasm` (`0.2.63`). | Drift vs. nightly `rustc` asm formatting. |

* **Strategic takeaway:** Keep **`cargo-show-asm`** strictly as a dev-only **`Interop`** inspector; never depend on it or `capstone` inside Sharbh runtime crates.

---

## Competitive Positioning and TCO

| Dimension | cargo-show-asm (`0.2.65`) | cargo-llvm-lines (`0.4.48`) | cargo-careful (`v0.4.10`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Native asm / IR / MIR viewer | LLVM IR line counter | UB-checked native runner | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual-permissive license; speeds low-level Rust optimization reviews locally without uploading proprietary code to external websites.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Systems engineer:** Confirms SIMD vectorization, bounds-check elision, and zero panic paths in hot Rust functions locally.
* **Performance reviewer:** Diffs assembly before/after refactors without pasting workspace code into web compilers.
* **Compiler learner:** Maps Rust source lines (`--rust`) directly onto emitted MIR, LLVM IR, and machine instructions.
* **Switching costs and lock-in:** Negligible — zero runtime or manifest lock-in; churn triggers include broken builds after Cargo updates (`#13672`) or missing target architectures in `capstone`.

---

## STRIDE Threat Model

| Category | Risk in cargo-show-asm (`0.2.65`) | Mitigation in Sharbh (`srx` / Dev Interop) |
| :--- | :--- | :--- |
| **Spoofing** | Ambiguous symbol match shows wrong function | Verify full demangled symbol signature |
| **Tampering** | Hostile object file targets `capstone 0.14` | Inspect only locally built trusted artifacts |
| **Repudiation** | Unrecorded compiler flags skew perf notes | Log `rustc --version` & `--release` flags |
| **Information Disclosure** | None locally (offline alternative to web tools) | Keep private code analysis offline |
| **Denial of Service** | Massive generic asm dump slows terminal | Filter tightly by function name or line |
| **Elevation of Privilege** | Runs `cargo` build scripts of inspected crate | Inspect only audited/trusted workspaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Cargo flag break (`#13672`) | Low | Medium | Failed asm lookup | Non-zero CLI exit | Upgrade to latest `0.2.65+` |
| Unrecognized asm syntax (`rep;movsq`) | Low | Low | Missing lines in view | Truncated output | Update (`#499` fix in `0.2.65`) |
| `capstone` build failure on new host | Low | Low | `--disasm` unavailable | Cargo compile error | Drop optional `disasm` feature |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor GitHub issues/tags |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust systems programmers, SIMD authors, embedded developers, and performance engineers. |
| **Positioning & Messaging** | Offline Compiler Explorer inside `cargo` for assembly, LLVM IR, and MIR inspection. |
| **Distribution & Acquisition Channels** | Distributed via `pacak/cargo-show-asm` (`1,005` stars) and crates.io (`0.2.65`). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Replaces manual `objdump`/`rustc --emit` workflows via one-command `cargo asm`. |
| **Ecosystem, Partnerships & Moats** | Polished `bpaf` UX, interleaved `--rust` + `--disasm` (`0.2.63`), active `#13672` maintenance. |
| **Retention, Expansion & Risks** | Strong developer mindshare; Cargo unstable metadata coupling remains the chief maintenance drag. |

### Sharbh Counter-GTM Playbook

* **Keep performance inspection offline:** Use `cargo-show-asm` locally instead of sending Sharbh source snippets to external web sandboxes.
* **Isolate optional C deps:** Leave `disasm` (`capstone 0.14`) opt-in and strictly out of Sharbh workspace crates.
* **Pair with quantitative gates:** Combine assembly checks with `criterion` benchmarks and `cargo-llvm-lines`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-show-asm Effective Today

* Popular dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust `edition = "2024"` tool (`1,005` stars, `0.2.65`, `0` GHSAs) delivering fast offline asm, LLVM IR, and MIR inspection with optional interleaved `--rust` + `--disasm` (`0.2.63`).

### 2. How Sharbh Outperforms or Uses It

* **Dev-only performance `Interop`:** Audits compiled hot paths in Sharbh's terminal, parser, and CRDT crates without adding runtime dependencies.
* **No unstable Cargo leakage:** Keeps `cargo_metadata/unstable` strictly inside external dev tooling rather than `srx-xtask`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Default `_unstable` feature coupling to fragile Cargo flags (`#13672`).
* Missing root `SECURITY.md` disclosure documentation and absent GitHub Release artifacts.

---

## Primary Sources

* [pacak/cargo-show-asm Repository (Apache-2.0 / MIT)](https://github.com/pacak/cargo-show-asm)
* [cargo-show-asm `Changelog.md` (`0.2.65`)](https://github.com/pacak/cargo-show-asm/blob/master/Changelog.md)
* [cargo-show-asm `Cargo.toml`](https://github.com/pacak/cargo-show-asm/blob/master/Cargo.toml)

---

## Cross-References

* [cargo-llvm-lines Dossier](../cargo-llvm-lines/README.md)
* [cargo-careful Dossier](../cargo-careful/README.md)
* [cargo-bisect-rustc Dossier](../cargo-bisect-rustc/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)