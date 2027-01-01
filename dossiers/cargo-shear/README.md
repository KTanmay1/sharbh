# cargo-shear

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [Boshen/cargo-shear](https://github.com/Boshen/cargo-shear)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2024"`, MSRV `1.95`) unused/misplaced Cargo dependency linter (`ra_ap_syntax 0.0.373`, `pulldown-cmark 0.13`, `toml_edit 0.25.15`, `cargo_metadata 0.23.1`, `rayon 1.12.0`, `bpaf 0.9.28`, `miette 7.6`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-shear** (`Boshen/cargo-shear`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `Boshen/cargo-shear` | SPDX `MIT` | release `v1.14.1` | stars `589` | pushed `2026-12-28` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships the `cargo shear` subcommand with `--fix`, `--deny-warnings`, `--format=json`, `--expand`, and `--check-test-targets`. |
| **TUI** | None | Non-interactive CLI with `miette` formatted diagnostics. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `589` stars, `29` forks, and `6` open issues on `Boshen/cargo-shear` (`main` branch, pushed `2026-12-28`; README marks tool feature-complete).
* **Verified releases:** Latest **`v1.14.1`** (`2026-11-13`), after **`v1.14.0`** (`2026-09-22`), **`v1.13.5`** (`2026-09-21`), **`v1.13.4`** (`2026-08-11`), and **`v1.13.3`** (`2026-07-25`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-01`):** No root `SECURITY.md` present.

---

## Core Concepts and Technical Mechanisms

* **Syntax-only fast scan:** Uses `ra_ap_syntax 0.0.373` and `rayon 1.12.0` to scan all workspace members, unit/integration tests, examples, benchmarks, and doc-comment code blocks (`pulldown-cmark 0.13`) without compiling the workspace.
* **Complements Rust `1.100.0` Cargo lints:** Native `unused_dependencies` and `unused_workspace_dependencies` miss `[dev-dependencies]`, disabled `cfg` branches, and inherited-but-unused workspace entries; `cargo-shear` checks all of them in one pass.
* **Safe manifest edits (`--fix`):** Rewrites `Cargo.toml` through `toml_edit 0.25.15`, removing unused non-optional dependencies and moving dev-only crates into `[dev-dependencies]`.
* **Hygiene bonuses:** Detects unlinked source files, empty source files, and `[lib]` `test = false` / `doctest = false` mismatches (`--check-test-targets`).
* **Optional nightly expansion (`--expand`):** Expands macro-generated crate references via nightly `rustc` when heuristics fall short (build scripts excluded).
* **Why Sharbh uses it as Interop:** Sharbh runs pure-Rust workspace validation via `cargo xtask`; **`cargo-shear`** serves as an optional **`Interop`** CI linter catching stale `[dev-dependencies]` and unlinked `.rs` files.

```mermaid
flowchart LR
    Ws["Cargo Workspace (Cargo.toml + src/)"] --> Meta["cargo_metadata 0.23.1"]
    Ws --> Syn["ra_ap_syntax + pulldown-cmark (rayon)"]
    Meta --> Diff["Usage vs. Manifest Diff"]
    Syn --> Diff
    Diff --> Fix["Report / JSON / toml_edit --fix"]
    Sharbh["Sharbh / cargo xtask (Interop)"] --> Fix
```

---

## Release Notes and Feature Evolution

* **`v1.14.1` (`2026-11-13`, `MIT`):** Latest patch release after `v1.14.0` (`2026-09-22`) and `v1.13.5` (`2026-09-21`).
* **Modern Rust baseline:** Manifest declares `edition = "2024"` and `rust-version = "1.95"`, using `release-plz.toml` and `AGENTS.md` / `CLAUDE.md` repo automation.
* **Feature-complete notice:** Upstream README documents comparison against Rust `1.100.0` Cargo lints (`#610`) and marks `cargo-shear` feature-complete.

---

## Application Settings, Keybindings, and Configuration Schema

* **CLI flags:** `cargo shear`, `--fix`, `--deny-warnings`, `--format=json`, `--expand`, and `--check-test-targets`.
* **Trust scope:** Reads workspace files and executes `cargo metadata --all-features` (which performs dependency resolution); `--fix` modifies `Cargo.toml` in place.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Run dry check in CI:** Execute `cargo shear --deny-warnings --format=json` to catch unused dependencies, empty files, and unlinked modules.
2. **Audit dev and platform branches:** Catch unused `[dev-dependencies]` and preserve Windows/Linux `cfg`-gated crates without cross-compiling.
3. **Apply targeted cleanup:** Run `cargo shear --fix` inside a clean worktree, then inspect the `Cargo.toml` diff and run `cargo test`.
4. **Pair with Cargo `1.100.0` lints:** Combine `cargo-shear` with `rustc`'s compiler-accurate `unused_dependencies` lint for macro-heavy crates.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `589` stars, `29` forks, and `6` open issues on `Boshen/cargo-shear` (`MIT`).
* **Advisory history:** `0` published GHSAs verified `2027-01-01`.
* **Scan latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-01`.
* **Cross-compiling issue (`#605`, open `2026-11-20`):** Reports error when cross-compiling with `cargo-xwin`.
* **Native Cargo lint overlap (`#610`, open `2026-12-10`):** Users ask how `cargo-shear` evolves after Rust `1.100.0` shipped native unused-crate warnings.
* **Heuristic false negatives:** Does not evaluate `cfg` predicates; stale unlinked files can mask an unused dependency until removed.

---

## Architectural Trade-offs and Limitations

* **Heuristic speed vs. compiler accuracy:** Scans syntax trees without compiling, yet misses macro-generated references unless `--expand` (nightly) runs.
* **`cargo metadata --all-features` prerequisite:** Still requires dependency resolution and lockfile access even without compilation.
* **Feature-complete posture:** Maintainers prioritize bug fixes and dependency bumps rather than major new analyzers.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `edition = "2024"`, `6` open issues. | Heuristic misses macros without nightly `--expand`. |
| Checks dev-deps, doc-tests, and unlinked files. | Feature-complete; overlaps Rust `1.100.0` lints. |

| Opportunities | Threats |
| :--- | :--- |
| Fast CI JSON report trims bloat before PRs. | Native Cargo lints expand to cover dev-deps. |
| `--check-test-targets` catches disabled tests. | `cargo-xwin` cross-compile bugs (`#605`). |

* **Strategic takeaway:** Run **`cargo-shear`** as an optional **`Interop`** CI companion beside Rust `1.100.0` native lints to keep Sharbh's `Cargo.toml` lean and catch unlinked files.

---

## Competitive Positioning and TCO

| Dimension | cargo-shear (`v1.14.1`) | cargo-machete (ref) | cargo-udeps (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | Refer to dossier | Refer to dossier | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust | Rust (nightly) | Pure Rust |
| Primary role | Unused/misplaced dep linter | Fast dep cleaner | Compiler-exact unused deps | Local-first ADE |
| Published GHSAs | `0` | Refer to dossier | Refer to dossier | N/A |

* **Operational TCO:** `$0` permissive license; near-zero maintenance (`6` open issues) and fast installation via `cargo binstall` or `brew`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Removes unused workspace dependencies across `40+` crates to cut CI compile times and audit surface.
* **Security engineer:** Shrinks supply-chain exposure by pruning stale optional and dev crates.
* **SRE / operator:** Tracks `--deny-warnings --format=json` exit codes inside automated PR gates.
* **Developer:** Catches empty files, unlinked modules, and misplaced `Cargo.toml` entries locally without nightly builds.
* **Switching costs and lock-in:** Negligible — zero runtime coupling; standard `Cargo.toml` edits work seamlessly with `cargo-machete` or native Cargo lints.

---

## STRIDE Threat Model

| Category | Risk in cargo-shear (`v1.14.1`) | Mitigation in Sharbh (`srx` CI) |
| :--- | :--- | :--- |
| **Spoofing** | Forged ignore exemptions mask unused crates | Review `[package.metadata.cargo-shear]` diffs |
| **Tampering** | `--fix` removes macro-required dependency | Run full `cargo test` after every `--fix` |
| **Repudiation** | Unrecorded automated manifest rewrites | Require signed commit review of `Cargo.toml` |
| **Information Disclosure** | None beyond local `cargo metadata` resolution | Run offline with `--locked` lockfile |
| **Denial of Service** | `--expand` triggers heavy nightly build | Restrict `--expand` to opt-in local checks |
| **Elevation of Privilege** | Unneeded transitive crate stays in graph | Run `cargo shear --deny-warnings` on PRs |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--fix` deletes macro-used crate | Medium | Low | Compile failure | `cargo check --all-targets` | Restore line + add ignore rule |
| Cross-compile fails (`#605`) | Low | Medium | CI check error | Target matrix | Run `cargo shear` on host target |
| Stale unlinked file hides unused dep | Low | Medium | Minor bloat | `--deny-warnings` flag | Delete unlinked file and re-run |
| Rust `1.100.0` overlap confuses devs | Low | Low | Duplicate warnings | Docs policy | Document split scope in `CONTRIBUTING.md` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Large Rust monorepo maintainers (Oxc, Rolldown, workspace-heavy teams) fighting dep bloat. |
| **Positioning & Messaging** | Fast AST-based detector and fixer for unused dependencies, misplaced crates, and unlinked files. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `cargo binstall`, Homebrew, and `Boshen/cargo-shear` (`589` stars). |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); maintained alongside Boshen's Oxc tooling. |
| **Sales Motion & Adoption Loop** | Zero-config CLI replacement for slower `cargo-udeps` runs in daily CI. |
| **Ecosystem, Partnerships & Moats** | Modern `edition = "2024"` stack (`ra_ap_syntax`, `toml_edit`, `rayon`) and `AGENTS.md` hygiene. |
| **Retention, Expansion & Risks** | Clean focus (`6` issues), though native Cargo `1.100.0` lints gradually narrow its unique gap. |

### Sharbh Counter-GTM Playbook

* **Two-layer dep hygiene:** Pair native Rust `1.100.0` compiler lints with `cargo-shear` for `[dev-dependencies]`, `cfg` branches, and unlinked `.rs` files.
* **Dry-run CI default:** Run `--deny-warnings --format=json` in CI and keep `--fix` strictly human-reviewed.
* **Track native Cargo parity:** Retire external dependency once upstream Cargo covers dev-deps and unlinked files.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-shear Effective Today

* Clean **`MIT`** `edition = "2024"` Rust CLI (`589` stars, `v1.14.1`, `6` open issues) catching unused dev-deps, misplaced crates, unlinked files, and test-target mismatches without compilation.

### 2. How Sharbh Outperforms or Uses It

* **Optional CI `Interop`:** Supplements Rust `1.100.0` native `unused_dependencies` checks across Sharbh's multi-crate workspace.
* **Safer automated hygiene:** Integrates JSON findings into `cargo xtask` checks instead of blindly mutating manifests.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Heuristic false negatives on macro-generated crate references without nightly `--expand`.
* Dependency on `cargo metadata --all-features` even when users want pure offline manifest lints.
* Cross-compilation edge-case failures with `cargo-xwin` (`#605`).

---

## Primary Sources

* [Boshen/cargo-shear Repository (MIT)](https://github.com/Boshen/cargo-shear)
* [cargo-shear `v1.14.1` Release Notes](https://github.com/Boshen/cargo-shear/releases/tag/v1.14.1)
* [Issue `#610`: Support for unused crates landed in Cargo](https://github.com/Boshen/cargo-shear/issues/610)
* [Issue `#605`: Cross-compiling error with `cargo-xwin`](https://github.com/Boshen/cargo-shear/issues/605)

---

## Cross-References

* [cargo-machete Dossier](../cargo-machete/README.md)
* [cargo-udeps Dossier](../cargo-udeps/README.md)
* [cargo-xwin Dossier](../cargo-xwin/README.md)
* [cargo-outdated Dossier](../cargo-outdated/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
