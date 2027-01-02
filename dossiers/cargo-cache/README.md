# cargo-cache

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [matthiaskrgr/cargo-cache](https://github.com/matthiaskrgr/cargo-cache)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`), verified in `Cargo.toml` (GitHub API reports `NOASSERTION`)
* **Language / Stack:** **Rust** (`edition = "2021"`, MSRV `1.62`, `resolver = "2"`) `$CARGO_HOME` size inspector and cleaner (`cargo_metadata 0.15.2`, `clap 3.0.0`, `dirs-next 2.0.0`, `flate2 1.0.25`, `chrono 0.4.23`, `git2/vendored-libgit2`, `rayon`, `remove_dir_all`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-cache** (`matthiaskrgr/cargo-cache`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `matthiaskrgr/cargo-cache` | SPDX `Apache-2.0` | release `0.8.3` | stars `1006` | pushed `2023-06-04` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo cache` to inspect `$CARGO_HOME` (`~/.cargo/`) sizes and selectively delete registry, git, and binary caches. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,006` stars, `25` forks, and `36` open issues on `matthiaskrgr/cargo-cache` (`master` branch, **quiet since `2023-06-04`**, not archived).
* **Verified releases (tags):** Latest **`0.8.3`**, after **`0.8.2`**, **`0.8.1`**, **`0.8.0`**, **`0.7.0`**, and **`0.6.3`**.
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present; `LICENSE-APACHE` and `LICENSE-MIT` verified directly.

---

## Core Concepts and Technical Mechanisms

* **`$CARGO_HOME` size breakdown:** Scans `~/.cargo/` subdirectories (registry index, `.crate` archives, unpacked sources, Git checkouts, and installed binaries) and displays formatted totals.
* **Selective cache eviction:** Deletes targeted cache buckets (`autoclean`, `trim`, `-r all`) instead of forcing destructive full-directory wipes.
* **Optional minimal CI feature (`ci-autoclean`):** Compiles a fast, stripped binary for ephemeral CI runners without full reporting dependencies.
* **Parallel directory deletion (`rayon`):** Enables `remove_dir_all/parallel` when the `rayon` feature is active to speed up large cache cleanups.
* **Cross-platform cache lookup:** Uses `dirs-next 2.0.0` to detect `CARGO_HOME` and `sccache` cache locations on Linux, macOS, and Windows.
* **Compressed archive inspection:** Depends on `flate2 1.0.25` and `tar` to inspect `.gz` registry archives and `chrono 0.4.23` for age comparisons.
* **Vendored C library weight:** Default features enable `vendored-libgit` (`git2/vendored-libgit2`), compiling libgit2 from source during installation.
* **Verified dual license (`NOASSERTION` trap):** GitHub API returns `NOASSERTION`, yet root `LICENSE-APACHE`, `LICENSE-MIT`, and `Cargo.toml` (`MIT/Apache-2.0`) confirm dual permissive licensing.
* **Stale dependency pins (`2023-06-04`):** Remains frozen on `edition = "2021"`, `rust-version = "1.62"`, `clap 3.0.0`, and `cargo_metadata 0.15.2`, causing **`#146` (`edition = "2024"` parse failure)**.
* **Why Sharbh uses it as Interop:** Sharbh reclaims idle disk space natively via `srx-flow reap` and targets `cargo-sweep` for `target/` cleanup; **`cargo-cache`** serves only as a legacy **`Interop`** reference for `~/.cargo/` inspection.

```mermaid
flowchart LR
    Home["CARGO_HOME (~/.cargo/)"] --> Scan["cargo-cache 0.8.3 (quiet since 2023)"]
    Scan --> Reg["registry/ (index, cache, src)"]
    Scan --> Git["git/ (db, checkouts)"]
    Scan --> Clean["autoclean / trim (rayon + remove_dir_all)"]
    Sharbh["Sharbh / srx-flow reap (Interop Ref)"] --> Clean
```

---

## Release Notes and Feature Evolution

* **`0.8.3` (`2023-06-04` push, `Apache-2.0` and `MIT`):** Latest tagged release after `0.8.2`, `0.8.1`, and `0.8.0`.
* **Maintenance stall:** Over `3.5` years without upstream commits by `2027-01-02`, leaving modern Cargo features unparsed (`#146`, `#143`).
* **Edition 2024 breakage:** Open issue `#146` (`2025-08-25`) documents failures parsing `edition = "2024"` in `Cargo.toml`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Feature flags:** `default`, `ci-autoclean`, `vendored-libgit`, `rayon`, `offline_tests`, and `bench`.
* **Trust scope:** Destructive deletion tool over `$CARGO_HOME`; always preview sizes before running eviction commands.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Inspect cache footprint:** Run `cargo cache` on developer machines running low on disk space.
2. **Avoid modern workspace parsing:** Expect failures on `edition = "2024"` manifests (`#146`) or custom `build-dir` layouts (`#143`).
3. **Prefer `srx-flow reap` and `cargo-sweep`:** Run Sharbh's maintained pure-Rust reaper for active worktree and `target/` cleanup.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,006` stars, `25` forks, and `36` open issues (`pushed_at: 2023-06-04`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Eviction throughput & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** No formal advisories filed, though stale dependencies (`clap 3.0`, `git2`, `flate2 1.0.25`) receive zero updates.
* **`edition = "2024"` parse failure (`#146`, open `2025-08-25`):** Cannot inspect modern Rust workspaces using Edition 2024.
* **Missing Cargo `build-dir` support (`#143`, open `2025-04-14`):** Ignores custom Cargo build directories.
* **UX bugs (`#145`, `#142`):** Reports unhelpful `No such file or directory` errors and duplicates output under `cargo cache -r all`.

---

## Architectural Trade-offs and Limitations

* **Unmaintained dependency freeze:** Three-plus years without commits blocks compatibility with modern `Cargo.toml` fields and Rust security patches.
* **Default `vendored-libgit2` overhead:** Forces heavy C builds unless users disable default features (`ci-autoclean`).
* **No worktree awareness:** Cleans `$CARGO_HOME` globally without understanding Sharbh's leased `CARGO_TARGET_DIR` slots.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| High awareness (`1,006` stars), dual **`Apache-2.0`**/`MIT`. | Quiet since `2023-06-04`; breaks on Edition 2024 (`#146`). |
| Minimal `ci-autoclean` feature + parallel delete. | Frozen `cargo_metadata 0.15`, `clap 3`, `vendored-libgit2`. |

| Opportunities | Threats |
| :--- | :--- |
| Informs pure-Rust `srx-flow reap` UX. | Native Cargo GC / cache pruning replaces it. |
| Highlights `$CARGO_HOME` disk-pressure needs. | Unpatched transitive deps age out silently. |

* **Strategic takeaway:** Keep **`cargo-cache`** as a legacy **`Interop`** reference only; rely on `srx-flow reap` and `cargo-sweep` for maintained Edition 2024 disk reclamation.

---

## Competitive Positioning and TCO

| Dimension | cargo-cache (`0.8.3`) | cargo-sweep (`v0.8.0`) | srx-flow `reap` (Sharbh) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`MIT`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** (legacy) | **`Interop`** | First-party tool | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust | Pure Rust | Pure Rust |
| Primary role | `~/.cargo/` cache cleaner | `target/` stale cleaner | Worktree/target reaper | Local-first ADE |
| Published GHSAs | `0` (quiet `2023`) | Refer to dossier | N/A | N/A |

* **Operational TCO:** `$0` permissive license, yet rising maintenance cost due to `#146` Edition 2024 failures and stale 2023 pins.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Diagnoses bloated `~/.cargo/` caches on developer laptops and shared CI runners.
* **Security engineer:** Flags stale unmaintained CLI binaries pinned to 2023 dependency trees.
* **SRE / operator:** Reclaims disk space safely before builds fail with `No space left on device`.
* **Developer:** Checks registry/git/bin cache sizes before running selective cleanup.
* **Switching costs and lock-in:** Negligible — standalone cache cleaner with zero manifest coupling; churn triggers include `#146` Edition 2024 breakage and `3.5`-year inactivity.

---

## STRIDE Threat Model

| Category | Risk in cargo-cache (`0.8.3`) | Mitigation in Sharbh (`srx-flow`) |
| :--- | :--- | :--- |
| **Spoofing** | GitHub `NOASSERTION` hides real license | Verify root `LICENSE-*` and `Cargo.toml` |
| **Tampering** | Stale `vendored-libgit2` / `tar` bugs | Avoid embedding; run only as external CLI |
| **Repudiation** | Silent destructive deletes inside `$CARGO_HOME` | Use `srx-flow reap --mode audit` first |
| **Information Disclosure** | Unhelpful error paths (`#145`) | Emit structured paths in `srx-flow` logs |
| **Denial of Service** | Fails on Edition 2024 (`#146`) during low disk | Use `srx-flow reap` + `cargo-sweep` |
| **Elevation of Privilege** | Symlink traversal during recursive delete | Confine deletion to verified cache roots |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Edition 2024 parse crash (`#146`) | Medium | High | Cleanup script fails | Workspace test | Switch to `srx-flow reap` / `cargo-sweep` |
| Stale transitive C dep CVE | Medium | Medium | Build/runtime exposure | `cargo audit` | Retire old `cargo-cache` binary |
| Accidental deletion of active crate cache | Low | Medium | Re-download delay | Dry-run preview | Re-fetch crates from registry |
| Missing `build-dir` awareness (`#143`) | Low | High | Disk stays full | `df -h` alert | Run `srx-flow reap` on leased dirs |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust developers and CI operators reclaiming disk space inside `~/.cargo/`. |
| **Positioning & Messaging** | Single CLI to visualize and prune Cargo registry, git, and binary caches. |
| **Distribution & Acquisition Channels** | Distributed via crates.io and `matthiaskrgr/cargo-cache` (`1,006` stars, `25` forks). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); solo-maintainer hobby project. |
| **Sales Motion & Adoption Loop** | Organic discovery when developers hit disk-full errors on Rust machines. |
| **Ecosystem, Partnerships & Moats** | Early mover recognition (`1,006` stars), now eroding from `3.5`-year inactivity. |
| **Retention, Expansion & Risks** | High churn risk as Edition 2024 (`#146`) and `build-dir` (`#143`) outpace `0.8.3`. |

### Sharbh Counter-GTM Playbook

* **Built-in worktree reaping:** `srx-flow reap [--mode audit|tier1|tier2|enforce]` handles disk hygiene natively across Sharbh's leased `CARGO_TARGET_DIR` slots.
* **Edition 2024 native:** Maintain zero legacy 2023 parser pins inside Sharbh tooling.
* **Safe audit-first UX:** Default to dry-run reporting before deleting cached artifacts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-cache Effective Today

* Widely recognized dual-permissive (**`Apache-2.0`** and **`MIT`**) `$CARGO_HOME` cleaner (`1,006` stars, `0.8.3`) with `ci-autoclean` and `rayon` deletion features.

### 2. How Sharbh Outperforms or Uses It

* **Legacy `Interop` reference:** Informs `~/.cargo/` bucket categories while Sharbh relies on `srx-flow reap` for active multi-worktree disk management.
* **Modern Edition 2024 support:** Avoids `#146` parse crashes and `#143` `build-dir` blind spots.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Three-plus years of maintenance silence leaving `cargo_metadata 0.15` and `clap 3` frozen.
* Default `vendored-libgit2` C build overhead for a directory cleanup CLI.
* Missing Edition 2024 (`#146`) and custom `build-dir` (`#143`) compatibility.

---

## Primary Sources

* [matthiaskrgr/cargo-cache Repository (Apache-2.0 / MIT)](https://github.com/matthiaskrgr/cargo-cache)
* [Issue `#146`: Fails to parse `edition = "2024"` in `Cargo.toml`](https://github.com/matthiaskrgr/cargo-cache/issues/146)
* [Issue `#143`: Cargo `build-dir` support](https://github.com/matthiaskrgr/cargo-cache/issues/143)
* [Issue `#142`: `cargo cache -r all` duplicates output](https://github.com/matthiaskrgr/cargo-cache/issues/142)

---

## Cross-References

* [cargo-sweep Dossier](../cargo-sweep/README.md)
* [cargo-hakari Dossier](../cargo-hakari/README.md)
* [cargo-outdated Dossier](../cargo-outdated/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
