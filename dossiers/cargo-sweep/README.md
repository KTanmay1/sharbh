# cargo-sweep

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [holmgr/cargo-sweep](https://github.com/holmgr/cargo-sweep)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2021"`) stale `target/` build-artifact cleaner (`clap 4.0.32`, `walkdir 2`, `rustc-stable-hash 0.1.2`, `cargo_metadata 0.9`, `crossterm 0.25.0`, `fern 0.6.2`, `human-size 0.4.3`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-sweep** (`holmgr/cargo-sweep`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `holmgr/cargo-sweep` | SPDX `MIT` | release `v0.8.0` | stars `1025` | pushed `2026-12-18` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo sweep` (`--time`, `--installed`, `--stamp`, `--file`, `--recursive`, `--dry-run`) cleaning stale `target/` files. |
| **TUI** | None | Non-interactive terminal output (`fern 0.6.2`, `crossterm 0.25.0`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,025` stars, `48` forks, `29` open issues, and `0` open PRs on `holmgr/cargo-sweep` (`master` branch, HEAD `bf8df7326e` committed and pushed `2026-12-18`, notes `cargo-storage` alternative).
* **Verified releases:** Latest **`v0.8.0`** (`2025-10-11`), after `v0.7.0` (`2023-10-05`), `v0.6.2` (`2021-05-25`), and `v0.6.0` (`2021-05-20`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Selective `target/` garbage collection:** Reclaims gigabytes from multi-worktree Rust builds by deleting artifacts older than N days (`--time`), unused by installed toolchains (`--installed`), or untouched since `--stamp`.
* **Tiny permissive dependency profile (`MIT`):** Ships only `clap 4.0.32`, `walkdir 2`, `rustc-stable-hash 0.1.2`, `cargo_metadata 0.9`, `crossterm 0.25.0`, `fern 0.6.2`, `human-size 0.4.3`, and `serde`.
* **Dry-run safety preview (`--dry-run`):** Calculates reclaimable disk bytes (`human-size 0.4.3`) before unlinking anything under `target/`.
* **Recursive multi-worktree sweep (`--recursive`):** Walks sibling checkouts and worktrees (ideal for disk-bounded Sharbh parallel sessions).
* **Fingerprint-based artifact matching (`rustc-stable-hash 0.1.2`):** Maps Cargo fingerprint metadata inside `target/` without compiling target projects.
* **Outdated `cargo_metadata 0.9` dependency:** Works reliably on standard layouts though multiple major versions behind upstream `cargo_metadata 0.23`.
* **LTO release profile (`lto = true`):** Ships a compact standalone CLI binary with fast startup.
* **Slow but steady maintenance:** Released `v0.8.0` (`2025-10-11`), `0` open PRs, and `2026-12-18` README note pointing users to `cargo-storage` as an alternative.
* **Zero runtime linkage:** Developer/CI disk-hygiene CLI only; never linked into Sharbh workspace crates.
* **Direct fit for Sharbh's disk-bounded workflow (`design/storage.md`):** Complements Sharbh's lean worktree discipline on tight laptops and runners.
* **Why Sharbh uses it as Interop:** Sharbh implements workspace policies inside `srx-xtask`; **`cargo-sweep`** serves as a handy optional **`Interop`** disk-reclamation CLI.

```mermaid
flowchart LR
    WT["Worktrees / target/ Directories"] --> CS["cargo sweep v0.8.0 (--time / --stamp)"]
    CS --> Walk["walkdir 2 + rustc-stable-hash 0.1.2"]
    Walk --> Dry["--dry-run Size Estimate (human-size)"]
    Dry --> Del["Prune Stale Build Artifacts"]
    Sharbh["Sharbh / srx-storage (Disk Hygiene Interop)"] --> CS
```

---

## Release Notes and Feature Evolution

* **`v0.8.0` (`2025-10-11`, `master` `bf8df7326e` `2026-12-18`, `1,025` stars, `MIT`):** Maintenance release maintaining compatibility with modern `target/` layouts; README now mentions `cargo-storage` (`2026-12-18`).
* **Multi-year sparse cadence:** Followed `v0.7.0` (`2023-10-05`), `v0.6.2` (`2021-05-25`), and `v0.6.0` (`2021-05-20`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`--time 30`, `--installed`, `--stamp`, `--file`, `--recursive`, `--dry-run`, `--maxsize`), plus `.cargo-sweep` timestamp markers.
* **Trust scope:** Performs recursive filesystem deletion inside `target/` folders; always run `--dry-run` first and verify `--recursive` root paths.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Preview with `--dry-run`:** Always inspect reclaimable bytes and matched directories before deleting active worktree artifacts.
2. **Pair with `design/storage.md`:** Run `cargo sweep --time 7 --recursive ~/Knowledge/worktrees` on disk-constrained dev machines.
3. **Avoid sweeping active parallel builds:** Do not delete `target/` entries out from under concurrent `cargo` processes (`--stamp` avoids racing fresh artifacts).
4. **Watch `cargo_metadata 0.9` lag:** Test on custom `build-dir` layouts before automating in CI.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,025` stars, `48` forks, `29` open issues, and `0` open PRs on `holmgr/cargo-sweep` (`MIT`).
* **Disk reclaimed & sweep latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Release frequency:** ~1–2 years between tagged releases (`v0.7.0` -> `v0.8.0`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Aging dependency versions:** Pins older `cargo_metadata 0.9`, `crossterm 0.25.0`, and `fern 0.6.2` crates.
* **Concurrent-build race risk:** Running `--time` aggressively during parallel Cargo builds can delete live intermediate artifacts mid-link.
* **Legacy CI artifact:** Still retains `.travis.yml` alongside GitHub Actions workflows.

---

## Architectural Trade-offs and Limitations

* **Selective `target/` pruning vs. `cargo clean`:** Preserves warm incremental builds while freeing gigabytes of stale outputs from old toolchains or crates.
* **Sparse maintenance vs. simple codebase:** Very small dependency graph stays reliable even with biennial releases.
* **No daemon or auto-budget enforcement:** Manual/cron invocation required rather than built-in disk quota enforcement.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `1,025` stars, `0` GHSAs, `0` open PRs. | Slow release cadence (`v0.8.0` `2025-10-11`). |
| `--dry-run`, `--stamp`, `--recursive`, tiny deps. | Old `cargo_metadata 0.9`; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Direct relief for multi-worktree Sharbh disks. | Concurrent build deletion races if misused. |
| Inspired `cargo-storage` note (`2026-12-18`). | Native Cargo GC (`-Z gc`) replacing wrappers. |

* **Strategic takeaway:** Keep **`cargo-sweep`** as an optional developer/CI **`Interop`** disk-hygiene CLI until native Cargo target GC stabilizes.

---

## Competitive Positioning and TCO

| Dimension | cargo-sweep (`v0.8.0`) | cargo-outdated (`v0.20.0`) | cargo-workspaces (`v0.4.2`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2024"`, `1.98`) | Rust (`edition = "2018"`, `1.85`) | Pure Rust |
| Primary role | Stale `target/` cleaner | Read-only drift reporter | Workspace publish manager | Local-first ADE |
| Open issues / PRs | `29` / `0` | `72` / `4` | `25` / `4` | N/A |

* **Operational TCO:** `$0` **`MIT`** license; saves developer SSD space and CI cache storage costs immediately.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Developer:** Frees tens of gigabytes of stale Rust build outputs across parallel worktrees without losing warm caches.
* **SRE / operator:** Caps CI runner `target/` disk growth with scheduled `--time` or `--stamp` pruning.
* **Platform engineer:** Runs `--dry-run` disk audits before enabling automated artifact eviction.
* **Security engineer:** Verifies symlinked directories outside `target/` cannot be traversed by automated deletion scripts.
* **Switching costs and lock-in:** Negligible — zero runtime or manifest dependency; migration friction is zero, and churn triggers include native Cargo `target/` GC or newer alternatives like `cargo-storage`.

---

## STRIDE Threat Model

| Category | Risk in cargo-sweep (`v0.8.0`) | Mitigation in Sharbh (`srx` / Storage Ops) |
| :--- | :--- | :--- |
| **Spoofing** | Ambiguous `target/` path deletes wrong tree | Run `--dry-run` with explicit scoped roots |
| **Tampering** | Concurrent sweep deletes active build file | Avoid sweeping running worktree dirs |
| **Repudiation** | Silent deletion hides missing cache reason | Log pruned bytes & flags in CI logs |
| **Information Disclosure** | None (local deletion utility only) | Keep logs free of local sensitive paths |
| **Denial of Service** | Unbounded `target/` growth fills SSD | Schedule `--time` sweeps per `storage.md` |
| **Elevation of Privilege** | Symlink inside `target/` redirects unlink | Audit `walkdir` non-follow default |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Deletes active parallel build file | Low | Medium | Failed concurrent build | Missing rlib error | Re-run build; skip active dirs |
| Wrong `--recursive` root path | Medium | Low | Lost cached artifacts | `--dry-run` review | Scope root explicitly |
| Old `cargo_metadata 0.9` parse issue | Low | Low | Failed sweep command | CLI error | Upgrade or prune manually |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track `holmgr/cargo-sweep` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust developers, monorepo teams, and CI operators battling multi-GB `target/` folders. |
| **Positioning & Messaging** | Reclaim stale Cargo build artifacts safely without blowing away warm caches. |
| **Distribution & Acquisition Channels** | Distributed via `holmgr/cargo-sweep` (`1,025` stars) and crates.io (`v0.8.0`). |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Organic word-of-mouth whenever Rust developers run out of SSD space. |
| **Ecosystem, Partnerships & Moats** | Well-known default with `--stamp`, `--installed`, and `--dry-run` ergonomics. |
| **Retention, Expansion & Risks** | Steady utility (`1,025` stars); native Cargo GC and `cargo-storage` represent future substitutes. |

### Sharbh Counter-GTM Playbook

* **Built-in disk budgets:** Document and enforce lean worktree cleanup inside `design/storage.md` and `srx-xtask`.
* **Dry-run first:** Always verify destructive cleanup paths before deleting cached artifacts.
* **No concurrent sweeps:** Guard active worktrees from accidental mid-build eviction.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-sweep Effective Today

* Lightweight **`MIT`** Rust disk-hygiene CLI (`1,025` stars, `v0.8.0`, `0` GHSAs, `0` open PRs) offering `--dry-run`, `--time`, `--stamp`, `--installed`, and `--recursive` pruning across `target/` directories.

### 2. How Sharbh Outperforms or Uses It

* **Optional developer/CI `Interop`:** Reclaims stale multi-worktree Rust build caches safely on tight laptops and runners without linking into `srxd`.
* **Disk-bounded workflow synergy:** Complements Sharbh's `design/storage.md` worktree lifecycle rules.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Outdated `cargo_metadata 0.9` / `.travis.yml` maintenance lag.
* Missing root `SECURITY.md` disclosure file and lack of built-in concurrent-build locking.

---

## Primary Sources

* [holmgr/cargo-sweep Repository (MIT)](https://github.com/holmgr/cargo-sweep)
* [cargo-sweep `v0.8.0` Release Notes](https://github.com/holmgr/cargo-sweep/releases/tag/v0.8.0)
* [cargo-sweep `Cargo.toml`](https://github.com/holmgr/cargo-sweep/blob/master/Cargo.toml)

---

## Cross-References

* [cargo-outdated Dossier](../cargo-outdated/README.md)
* [cargo-workspaces Dossier](../cargo-workspaces/README.md)
* [cargo-quickinstall Dossier](../cargo-quickinstall/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)