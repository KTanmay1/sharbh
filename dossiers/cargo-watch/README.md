# cargo-watch

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [watchexec/cargo-watch](https://github.com/watchexec/cargo-watch)
* **Access & License:** Public domain dedication, **`CC0-1.0`** (`LICENSE`) — **`archived: true`** (`pushed_at: 2025-01-14`, superseded by `watchexec` CLI)
* **Language / Stack:** **Rust** (`edition = "2021"`, `rust-version = "1.75.0"`) frozen file-watching Cargo wrapper (`clap 2.34.0`, `watchexec 1.17.2`, `cargo_metadata 0.18.1`, `dotenvy 0.15.6`, `notify-rust 4.7.0`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **cargo-watch** (`watchexec/cargo-watch`, redirect alias `passcod/cargo-watch`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `watchexec/cargo-watch` | SPDX `CC0-1.0` | release `v8.5.3` | stars `2846` | pushed `2025-01-14` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Legacy `cargo watch -x check` file-watcher wrapper (frozen/archived; replaced by `watchexec`). |
| **TUI** | None | Non-interactive terminal clearing and command re-execution only. |
| **Desktop GUI** | None | No bundled desktop UI (optional desktop alerts via `notify-rust 4.7.0`). |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Legacy docs under `watchexec.github.io/docs/#cargo-watch`. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,846` stars, `86` forks, `33` open issues, and `5` open PRs on `watchexec/cargo-watch` (`8.x` branch, HEAD `58e792b99f` committed `2024-10-02`, pushed `2025-01-14`, **`archived: true`**; redirect alias `passcod/cargo-watch`).
* **Verified releases:** Latest **`v8.5.3`** (`2024-10-02`), after `v8.5.2` (`2024-01-05`), `v8.5.1` (`2024-01-04`), and `v8.5.0` (`2024-01-04`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Formal archive status (`archived: true`, `pushed 2025-01-14`):** Explicitly archived by the `watchexec` maintainer; users are directed to the active `watchexec` CLI or `bacon`.
* **Why Sharbh disqualifies it:** Sharbh disqualifies archived upstream repositories under `AGENTS.md` Section 2 regardless of permissive **`CC0-1.0`** dedication.
* **Rename lineage (`passcod/cargo-watch` -> `watchexec/cargo-watch`):** Historically maintained by Félix Saparelli before migrating under the `watchexec` org and archiving.
* **Frozen legacy dependency tree (`Cargo.toml`):** Stuck on `clap 2.34.0`, `watchexec 1.17.2`, `cargo_metadata 0.18.1`, `dotenvy 0.15.6`, `notify-rust 4.7.0`, and `rust-version = "1.75.0"`.
* **Single-purpose Cargo command loop:** Watched workspace source files and re-ran `cargo check`, `cargo test`, or `cargo run` on save (`-x check -x test`).
* **Optional desktop notifications (`notify-rust 4.7.0`):** Emitted pass/fail OS toast alerts during inner-loop editing.
* **Environment file injection (`dotenvy 0.15.6`):** Loaded local `.env` files automatically into spawned Cargo subprocesses — a pattern Sharbh rejects for secret safety.
* **Packaging artifacts (`CITATION.cff`, Debian/RPM metadata):** Included `cargo-watch.1.ronn`, shell completions, and DEB/RPM specs inside its frozen `8.x` tree.
* **Release profile tuning:** Compiled with `lto = true`, `panic = "abort"`, and `codegen-units = 1` for tiny single-binary installs.
* **Zero active CVEs (`0` GHSAs):** Clean historical advisory record, yet frozen dependencies receive zero future security patches.
* **Active Sharbh alternative:** Use Sharbh's native pure-Rust file watcher inside `srxd`, or externally invoke active `watchexec` / `bacon` instead of archived `cargo-watch`.

```mermaid
flowchart LR
    Save["Source File Save"] --> Old["watchexec/cargo-watch v8.5.3 (Archived 2025-01-14)"]
    Old --> Loop["Frozen clap 2.34 + watchexec 1.17.2"]
    Save --> New["Active watchexec / bacon / Sharbh Watcher"]
    New --> Cmd["cargo check / test Loop"]
    Sharbh["Sharbh Policy Gate"] --> Block["Disqualified: Archived Repository"]
```

---

## Release Notes and Feature Evolution

* **`v8.5.3` (`2024-10-02`, `8.x` `58e792b99f`, pushed `2025-01-14`, `archived: true`):** Final release on the frozen `8.x` branch (`2,846` stars, `CC0-1.0`).
* **2024 final series:** Followed `v8.5.2` (`2024-01-05`), `v8.5.1` (`2024-01-04`), and `v8.5.0` (`2024-01-04`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`-x`, `-s`, `-w`, `-i`, `--no-ignore`), `.env` autoloading (`dotenvy 0.15.6`), and `cargo-watch.1` manpage options.
* **Trust scope:** Excluded from Sharbh active dependencies (`Disqualified`, archived `2025-01-14`); read-only historical reference only.
* **Keybindings:** Non-interactive terminal loop (`Ctrl-C` exit).

---

## Developer Workflow Analysis

1. **Migrate to `watchexec` or `bacon`:** Replace `cargo watch -x check` in dev scripts and CI docs with active `watchexec` or Sharbh's native watcher.
2. **Audit `.env` autoloading:** Never copy `dotenvy` secret-injection behavior into child processes inside Sharbh.
3. **Remove frozen container pins:** Flag `cargo-watch` installs inside devcontainer/Dockerfile specs so stale `clap 2`/`watchexec 1.17` binaries retire cleanly.
4. **Preserve alias records:** Track `passcod/cargo-watch` -> `watchexec/cargo-watch` inside `dossiers/sources.md`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,846` stars, `86` forks, `33` open issues, and `5` open PRs on archived `watchexec/cargo-watch` (`CC0-1.0`, alias `passcod/cargo-watch`).
* **Debounce latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Last push:** `2025-01-14` (over 2 years stagnant as of `2027-01-01`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; repository is read-only (`archived: true`), so zero future fixes will ship.
* **Missing root `SECURITY.md`:** No disclosure policy in the frozen tree.
* **Frozen legacy deps:** `clap 2.34.0`, `watchexec 1.17.2`, `cargo_metadata 0.18.1`, and `dotenvy 0.15.6` are multiple major versions behind upstream.
* **`.env` child-process exposure:** Automatically loading `.env` secrets into watched child commands conflicts with Sharbh's fail-closed secret-proxy model.

---

## Architectural Trade-offs and Limitations

* **Simple Cargo-only ergonomics vs. general `watchexec`:** Wrapping `watchexec 1.17.2` in a narrow Cargo CLI gave instant familiarity yet duplicated maintenance until archival.
* **Stuck major versions (`edition = "2021"`, `1.75`):** Avoided breaking changes by stopping development completely.
* **Archived maintenance status:** Unsuitable for modern Rust `1.100.x` workspaces or long-term onboarding guides.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`CC0-1.0`**, `2,846` stars, `0` GHSAs. | **Archived (`2025-01-14`)**; frozen `clap 2.34`. |
| Classic DX popularized watch-on-save Cargo loops. | Legacy `watchexec 1.17`; `.env` autoload; no `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Users migrate cleanly to `watchexec` / `bacon`. | Stale tutorials keep installing frozen binaries. |
| Validates Sharbh built-in watch-loop UX. | Unpatched transitive crates in old binaries. |

* **Strategic takeaway:** Keep **`cargo-watch`** **`Disqualified`** (archived `2025-01-14`); rely on Sharbh's native watcher or active `watchexec`/`bacon`.

---

## Competitive Positioning and TCO

| Dimension | cargo-watch (`v8.5.3`) | cargo-tarpaulin (`0.39.0`) | cargo-msrv (`v0.20.0-beta.7`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`CC0-1.0`** (archived) | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2024"`) | Rust (9 crates) | Pure Rust |
| Primary role | Retired file watcher | Coverage (LLVM + `ptrace`) | MSRV finder & verifier | Local-first ADE |
| Last push | `2025-01-14` | `2026-12-28` | `2026-12-31` | Active |

* **Operational TCO:** Keeping an archived wrapper installed creates slow deprecation debt and stale transitive dependencies with zero upstream fixes.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer:** Re-runs `cargo check` or `cargo test` automatically on file save via active `watchexec` or `bacon`.
* **Platform engineer:** Removes archived `cargo-watch` pins from shared team devcontainer images and setup scripts.
* **Security engineer:** Audits legacy `.env` autoloading tools that leak secrets directly into child build processes.
* **SRE / operator:** Tracks `passcod/cargo-watch` -> `watchexec/cargo-watch` redirect hygiene in internal docs.
* **Switching costs and lock-in:** Low — replacing `cargo watch -x check` with `watchexec` or `bacon` takes minutes; migration friction stays tiny, and churn triggers include the `2025-01-14` archive and frozen `clap 2` / `watchexec 1.17` deps.

---

## STRIDE Threat Model

| Category | Risk in cargo-watch (`v8.5.3`) | Mitigation in Sharbh (`srx` Policy Gate) |
| :--- | :--- | :--- |
| **Spoofing** | Stale `passcod/` redirect tricks installers | Disqualify archived tool; log alias lineage |
| **Tampering** | Frozen transitive deps receive zero fixes | Retire binary; use active `watchexec` / `srxd` |
| **Repudiation** | Old tutorials silently install archived crate | Flag `Disqualified` in Sharbh catalog |
| **Information Disclosure** | `dotenvy 0.15.6` injects `.env` into children | Keep secrets outside child processes in `srx` |
| **Denial of Service** | Infinite rebuild loops on ignored target files | Use maintained watcher with ignore filters |
| **Elevation of Privilege** | `-s` shell hooks execute arbitrary commands | Sandbox child tasks under Sharbh policy |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpatched vuln in frozen `8.x` dep | Medium | Medium | Dev-machine risk | `archived: true` / audit | Migrate to `watchexec` or `bacon` |
| `.env` secrets leaked to child proc | Medium | Medium | Secret exposure | Security review | Use Sharbh secret proxy instead |
| Broken newer Cargo flag compat | Low | Medium | Failing watch loop | CLI error | Switch to active `watchexec` |
| Missing root `SECURITY.md` | Low | Low | No disclosure route | Repo check | Retire tool completely |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Historical Rust developers running inner-loop watch-on-save workflows. |
| **Positioning & Messaging** | Simple Cargo wrapper over `watchexec` (now formally retired in favor of `watchexec`). |
| **Distribution & Acquisition Channels** | Archived GitHub repo `watchexec/cargo-watch` (`2,846` stars, alias `passcod/cargo-watch`). |
| **Pricing, Packaging & Monetization** | Free **`CC0-1.0`** public domain (`$0`); zero active maintenance. |
| **Sales Motion & Adoption Loop** | Long tail of blog posts still mentions `cargo watch` despite archival on `2025-01-14`. |
| **Ecosystem, Partnerships & Moats** | Spawned the broader `watchexec` ecosystem before folding users directly into `watchexec`. |
| **Retention, Expansion & Risks** | Lifecycle ended; active development moved permanently to `watchexec` and `bacon`. |

### Sharbh Counter-GTM Playbook

* **Built-in zero-wrapper UX:** Sharbh provides native watch-and-verify loops inside `srxd` without asking developers to install external watch wrappers.
* **No `.env` child leaks:** Strictly forbid autoloading plaintext `.env` credentials into spawned compiler or agent tasks.
* **Automate archive gates:** Mark `archived: true` repositories **`Disqualified`** even when **`CC0-1.0`**.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-watch Effective Today

* Historically iconic **`CC0-1.0`** Rust wrapper (`2,846` stars, `v8.5.3`) that popularized save-triggered `cargo check`/`test` loops before retiring cleanly into `watchexec` (`2025-01-14`).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified` (archived):** Excluded under `AGENTS.md` Section 2 due to `archived: true` status (`pushed 2025-01-14`) and frozen dependencies.
* **Native inner loop:** Sharbh builds save-triggered verification directly inside `srxd` with strict secret isolation.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Autoloading `.env` files straight into child subprocesses (`dotenvy 0.15.6`).
* Shipping frozen `clap 2.34` / `watchexec 1.17.2` binaries inside developer onboarding docs.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [watchexec/cargo-watch Archived Repository (CC0-1.0)](https://github.com/watchexec/cargo-watch)
* [cargo-watch `v8.5.3` Release Notes](https://github.com/watchexec/cargo-watch/releases/tag/v8.5.3)
* [cargo-watch `Cargo.toml`](https://github.com/watchexec/cargo-watch/blob/8.x/Cargo.toml)

---

## Cross-References

* [butane Dossier](../butane/README.md)
* [cargo-component Dossier](../cargo-component/README.md)
* [cargo-make Dossier](../cargo-make/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)