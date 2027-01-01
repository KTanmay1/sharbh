# cargo-make

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [sagiegurari/cargo-make](https://github.com/sagiegurari/cargo-make) ([cargo-make Docs](https://sagiegurari.github.io/cargo-make/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2021"`) TOML task runner and build orchestrator (`cargo-make`, `makers`, `duckscript 0.10.3`, `duckscriptsdk 0.14.0`, `cargo_metadata 0.23`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-make** (`sagiegurari/cargo-make`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `sagiegurari/cargo-make` | SPDX `Apache-2.0` | release `0.39.0` | stars `2968` | pushed `2026-12-31` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships both `cargo-make` subcommand and standalone `makers` binary driven by `Makefile.toml`. |
| **TUI** | None | Non-interactive terminal logging with `colored 3` output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`sagiegurari.github.io/cargo-make/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,968` stars, `153` forks, `19` open issues, and `2` open PRs on `sagiegurari/cargo-make` (`master` branch, HEAD `25879ec120` committed and pushed `2026-12-31`).
* **Verified releases:** Latest **`0.39.0`** (`2026-12-31`), after `0.38.3` (`2026-12-31`), `0.38.2` (`2026-12-30`), and `0.38.1` (`2026-12-30`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories; ships `AGENTS.md`, `.typos.toml`, and `.rusty-hook.toml`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Dual binaries (`cargo-make`, `makers`):** Invokes task graphs either via `cargo make <task>` or standalone `makers` outside Cargo contexts.
* **Global task hooks (`0.39.0`, `2026-12-31`):** Adds `before_each_task` and `after_each_task` hooks wrapping public tasks, exposing `CARGO_MAKE_HOOK_CALLER` with per-task override/disable flags.
* **Embedded scripting runtime (`duckscript 0.10.3`, `duckscriptsdk 0.14.0`):** Runs cross-platform scripts inside `Makefile.toml` without bash or PowerShell dependencies.
* **Deterministic env loading (`#1344`, `0.38.2`, `envmnt 0.10.4`):** Loads environment variables alphabetically and turns on TOML `preserve_order`.
* **Shell completion split (`0.38.3`, `2026-12-31`):** Lists Fish completions one task per line and installs separate `cargo-make`, `makers`, and `cargo` completion files safely.
* **Embedded OpenSSL bump (`0.38.1`, `2026-12-30`):** Updates bundled OpenSSL to `3.5.10` alongside string-boolean task parsing (`#1084`).
* **Workspace metadata & CI awareness (`cargo_metadata 0.23`, `ci_info 0.14.16`):** Detects CI vendors and iterates Cargo workspace members cleanly.
* **Signal and CLI helpers (`ctrlc 3`, `cliparser 0.1.3`, `dirs-next 2`, `colored 3`):** Handles interrupts gracefully and parses custom task flags.
* **Repository hygiene (`AGENTS.md`, `.typos.toml`, `.rusty-hook.toml`):** Ships coding-agent instructions, spell checks, and Git hook configuration.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `sagiegurari/cargo-make`.
* **Why Sharbh uses it as Interop:** Sharbh implements build automation directly in type-checked pure-Rust **`crates/srx-xtask`** (`cargo xtask`); **`cargo-make`** stays an optional external **`Interop`** runner for third-party `Makefile.toml` repos.

```mermaid
flowchart LR
    Toml["Makefile.toml + before/after Hooks (0.39.0)"] --> CLI["cargo-make / makers CLI"]
    CLI --> Script["duckscript 0.10.3 + envmnt 0.10.4"]
    Script --> Tasks["Cargo / Shell / Plugin Tasks"]
    Sharbh["Sharbh / srx-xtask (Pure Rust Alternative)"] -.->|"External Repos Only"| CLI
```

---

## Release Notes and Feature Evolution

* **`0.39.0` (`2026-12-31`, `master` `25879ec120`, `2,968` stars, `Apache-2.0`):** Added global `before_each_task` and `after_each_task` hooks with `CARGO_MAKE_HOOK_CALLER` and per-task override/disable controls.
* **Very rapid end-2026 cadence:** Followed `0.38.3` (`2026-12-31`, Fish completion split), `0.38.2` (`2026-12-30`, `#1344`), and `0.38.1` (`2026-12-30`, `#1084`, OpenSSL `3.5.10`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `Makefile.toml` (`[config]`, `[env]`, `[tasks.*]`, `extend`), `CARGO_MAKE_HOOK_CALLER`, and CLI flags (`--profile`, `--cwd`, `--makefile`, `--list-all-steps`).
* **Trust scope:** `Makefile.toml` tasks, `extend` imports, plugins, and embedded `duckscript` blocks execute arbitrary host commands; never run untrusted repos outside a sandbox.
* **Keybindings:** None; non-interactive CLI task runner.

---

## Developer Workflow Analysis

1. **Prefer `cargo xtask` inside Sharbh:** Keep repository validation, doc sync, and packaging in compiled pure-Rust `crates/srx-xtask`.
2. **Audit external `Makefile.toml`:** Inspect `extend` URLs, `before_each_task` hooks (`0.39.0`), and `duckscript` blocks before running third-party repos.
3. **Avoid bundled OpenSSL inside core:** Do not import `cargo-make` as a library dependency inside pure-Rust workspaces.
4. **Pin release versions:** Track exact `0.39.0+` releases because patch churn occurs rapidly.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,968` stars, `153` forks, `19` open issues, and `2` open PRs on `sagiegurari/cargo-make` (`Apache-2.0`).
* **Task startup latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived CLI binary).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active advisories reported on `sagiegurari/cargo-make`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Arbitrary TOML task & `extend` execution:** Loading remote `Makefile.toml` files or running unreviewed `duckscript` tasks grants full developer-host execution.
* **Embedded OpenSSL maintenance burden:** Requires emergency patch bumps (like OpenSSL `3.5.10` in `0.38.1`) compared to pure-`rustls` tools.

---

## Architectural Trade-offs and Limitations

* **TOML + `duckscript` vs. `cargo xtask`:** Fast to define ad-hoc shell workflows declaratively, yet loses compile-time type safety and IDE refactoring.
* **Zero-shell portability vs. custom DSL:** `duckscript` runs across OSes without bash, yet forces contributors to learn another scripting syntax.
* **Rapid release cadence vs. stability:** Four releases across two days (`2026-12-30`–`31`) demand deliberate pinning in CI.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, `2,968` stars, `0` GHSAs. | Untyped TOML + `duckscript` DSL sprawl. |
| Cross-OS `makers`, `0.39.0` hooks, active author. | Embedded OpenSSL `3.5.10`; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Bridges shell-heavy multi-OS Rust repos. | Remote `extend` / hook execution risk. |
| First-class `AGENTS.md` and `.typos.toml`. | `just` and `cargo xtask` dominate modern Rust. |

* **Strategic takeaway:** Keep **`cargo-make`** strictly as an optional external **`Interop`** runner for third-party repos; Sharbh automates everything inside pure-Rust **`crates/srx-xtask`**.

---

## Competitive Positioning and TCO

| Dimension | cargo-make (`0.39.0`) | cargo-release (`v1.1.7`) | cargo-edit (`v0.13.14`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | TOML task runner | Local release orchestrator | `upgrade`/`set-version` CLI | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** license; higher long-term maintenance cost for large `Makefile.toml` trees vs. typed `cargo xtask`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Runs standardized multi-step Rust build/lint/deploy workflows uniformly across Linux, macOS, and Windows.
* **SRE / operator:** Inspects `Makefile.toml` hooks and env ordering (`#1344`) across external repositories.
* **Developer:** Triggers complex workspace tasks with one `cargo make <name>` command.
* **Switching costs and lock-in:** Medium — complex `duckscript` blocks and `extend` hierarchies require refactoring when migrating to `cargo xtask` or `just`; churn triggers include untyped config sprawl, OpenSSL maintenance, and preference for pure-Rust `xtask`.

---

## STRIDE Threat Model

| Category | Risk in cargo-make (`0.39.0`) | Mitigation in Sharbh (`srx` / `srx-xtask`) |
| :--- | :--- | :--- |
| **Spoofing** | Remote `extend` file altered upstream | Never run untrusted `Makefile.toml` configs |
| **Tampering** | Global `before_each_task` hook hijacks run | Inspect hooks and run in isolated sandboxes |
| **Repudiation** | Task runner bypasses version/doc checks | Enforce `cargo xtask` in `.githooks/pre-commit` |
| **Information Disclosure** | Env vars dumped by `duckscript` step | Keep secrets outside child task environments |
| **Denial of Service** | Recursive task dependency loop stalls CI | Use typed compiled `srx-xtask` subcommands |
| **Elevation of Privilege** | Embedded OpenSSL `3.5.10` or script RCE | Avoid OpenSSL in core; prefer `rustls` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Untrusted `Makefile.toml` runs code | High | Low | Developer host compromise | Config review | Sandbox untrusted repo execution |
| Embedded OpenSSL CVE lag | Medium | Medium | Build/download exposure | Advisory scan | Pin `0.38.1+` (`3.5.10`) or use `rustls` |
| Rapid release churn breaks CI | Low | Medium | Unexpected hook behavior | Version lock check | Pin exact `0.39.0` tag |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Cross-platform Rust teams preferring declarative TOML task runners over shell scripts. |
| **Positioning & Messaging** | Feature-rich Rust task runner and build orchestrator powered by `Makefile.toml` and `duckscript`. |
| **Distribution & Acquisition Channels** | Distributed via `sagiegurari/cargo-make` (`2,968` stars), crates.io, Homebrew, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); single core maintainer (`sagiegurari`, `19` open issues). |
| **Sales Motion & Adoption Loop** | Zero-dependency cross-OS `duckscript` appeals to Windows/Linux polyglot repos. |
| **Ecosystem, Partnerships & Moats** | Rich built-in task library and long track record (`0.39.0`). |
| **Retention, Expansion & Risks** | Loyal user base; modern Rust teams increasingly favor `cargo xtask` or `just`. |

### Sharbh Counter-GTM Playbook

* **Typed automation first:** Keep Sharbh build/docs/validation code compiled inside pure-Rust `crates/srx-xtask` (`Edition 2024`).
* **Zero OpenSSL in core:** Avoid task runners bundling C OpenSSL when pure-Rust `rustls` works.
* **No untrusted hooks:** Treat external `Makefile.toml` files identically to executable scripts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-make Effective Today

* Actively maintained **`Apache-2.0`** Rust task runner (`2,968` stars, `153` forks, `0.39.0`) on Edition 2021, delivering `cargo-make`/`makers`, global `before_each_task`/`after_each_task` hooks (`0.39.0`), `duckscript 0.10.3`, alphabetical env loading (`#1344`), OpenSSL `3.5.10` (`0.38.1`), `AGENTS.md`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **External task `Interop`:** Available for inspecting or executing third-party repositories that ship `Makefile.toml`.
* **Superior internal pattern:** `crates/srx-xtask` provides type-checked, refactor-safe, zero-DSL pure-Rust automation.
* **Cleaner TLS stack:** Avoids embedding C OpenSSL (`3.5.10`) in Sharbh tooling.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Replacing type-checked Rust automation with untyped TOML + `duckscript` task graphs.
* Bundling C OpenSSL dependencies inside routine developer task runners.
* Missing root `SECURITY.md` disclosure file in arbitrary-command build tools.

---

## Primary Sources

* [sagiegurari/cargo-make Repository (Apache-2.0)](https://github.com/sagiegurari/cargo-make)
* [cargo-make `0.39.0` Release Notes](https://github.com/sagiegurari/cargo-make/releases/tag/0.39.0)
* [cargo-make Documentation](https://sagiegurari.github.io/cargo-make/)

---

## Cross-References

* [cargo-release Dossier](../cargo-release/README.md)
* [cargo-edit Dossier](../cargo-edit/README.md)
* [cargo-generate Dossier](../cargo-generate/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
