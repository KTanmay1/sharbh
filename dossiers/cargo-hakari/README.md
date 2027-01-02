# cargo-hakari

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [guppy-rs/guppy](https://github.com/guppy-rs/guppy) | [docs.rs/cargo-hakari](https://docs.rs/cargo-hakari)
* **Access & License:** Open-source permissive, dual **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"` in `tools/cargo-hakari`, `resolver = "2"`) Cargo `workspace-hack` generator and dependency-graph toolkit (`guppy`, `hakari`, `target-spec`, `cargo 0.102.0`, `cargo_metadata 0.23.1`, `cfg-expr 0.20.10`, `camino 1.2.6`, `atomicwrites 0.4.4`, `clap 4.6.7`, `duct 1.1.2`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-hakari** (`guppy-rs/guppy`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `guppy-rs/guppy` | SPDX `Apache-2.0` | release `cargo-hakari-0.9.40` | stars `315` | pushed `2027-01-01` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo hakari` (`tools/cargo-hakari`) with `init`, `generate`, `verify`, `manage-deps`, and `explain` workflows, plus `cargo-guppy`. |
| **TUI** | None | Non-interactive CLI and Rust libraries only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | API documentation hosted on docs.rs only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `315` stars, `28` forks, and `29` open issues on `guppy-rs/guppy` (`main` branch, pushed `2027-01-01`).
* **Verified releases:** Latest **`cargo-hakari-0.9.40`**, **`hakari-0.19.0`**, and **`guppy-0.19.3`** (`2026-12-29`), after **`target-spec-3.9.0`** and **`guppy-0.19.2`** (`2026-12-26`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` present; predecessor `facebookincubator/cargo-guppy` redirects to archived `facebookarchive/cargo-guppy`.

---

## Core Concepts and Technical Mechanisms

* **Workspace-hack feature unification:** Computes the union of dependency features across workspace crates and writes a `workspace-hack` package so repeated `cargo check` and `cargo test` commands reuse compiled artifacts.
* **Multi-crate `guppy` graph engine:** Splits `guppy`, `cargo-guppy`, `guppy-cmdlib`, `guppy-summaries`, `target-spec`, and `target-spec-miette` alongside `tools/hakari`, `tools/cargo-hakari`, and `tools/determinator`.
* **Cargo library integration:** Embeds `cargo 0.102.0` (`features = ["vendored-libgit2"]`) and `cargo_metadata 0.23.1` to match Cargo's dependency resolver semantics directly.
* **Target-triple evaluation:** Uses `cfg-expr 0.20.10` and `target-spec 3.9.0` to compute feature unification accurately across Linux, macOS, and Windows triples.
* **Signal-safe subprocess wrapper:** Configures `duct 1.1.2` with `default-features = false` explicitly to avoid pulling `signal-hook` via `SIGCHLD` handling.
* **Atomic UTF-8 file updates:** Uses `camino 1.2.6` and `atomicwrites 0.4.4` so interrupted `workspace-hack` regeneration does not leave truncated manifests.
* **Modern Rust baseline:** `tools/cargo-hakari/Cargo.toml` uses `edition = "2024"` inside a `resolver = "2"` workspace with `clap 4.6.7` and workspace lint inheritance.
* **Determinator CI helper:** Includes `tools/determinator` to compute affected workspace packages from Git diffs for selective CI runs.
* **Open `no_std` stub request (`#828`):** Tracks making the published `workspace-hack` stub compatible with `no_std` embedded workspaces.
* **Why Sharbh uses it as Interop:** Sharbh runs pure-Rust build orchestration inside `cargo xtask`; **`cargo-hakari`** serves as an optional **`Interop`** build-speed tool for large multi-crate workspaces without entering Sharbh's runtime.

```mermaid
flowchart LR
    Ws["Large Cargo Workspace"] --> Gup["guppy 0.19.3 + target-spec 3.9.0"]
    Gup --> Hak["hakari 0.19.0 Feature Unifier"]
    Hak --> Hack["workspace-hack/Cargo.toml"]
    Hack --> Build["Shared Cargo Target Artifacts"]
    Sharbh["Sharbh / cargo xtask (Interop)"] --> Hak
```

---

## Release Notes and Feature Evolution

* **`cargo-hakari-0.9.40` & `hakari-0.19.0` (`2026-12-29`, `Apache-2.0` and `MIT`):** Coordinated release alongside `guppy-0.19.3` (`2026-12-29`) and `target-spec-3.9.0` (`2026-12-26`).
* **Edition 2024 adoption:** Upgraded `tools/cargo-hakari` to `edition = "2024"` while tracking `cargo 0.102.0` and `criterion 0.8.2`.
* **Active single-repo stewardship:** Continued active commits on `2027-01-01` under `guppy-rs/guppy` after the legacy `facebookincubator/cargo-guppy` repo was archived.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration file:** `.config/hakari.toml` controls `hakari-package`, `resolver`, `dep-format-version`, `platforms`, `traversal-excludes`, and `final-excludes`.
* **Trust scope:** Reads local workspace metadata and writes `workspace-hack/Cargo.toml` plus member dependency entries via `atomicwrites`; performs zero runtime network calls when `--offline`.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Initialize hack crate:** Run `cargo hakari init` once to scaffold `workspace-hack/`.
2. **Generate unified features:** Execute `cargo hakari generate` and `cargo hakari manage-deps` after dependency upgrades.
3. **Verify in CI:** Run `cargo hakari verify` to detect stale `workspace-hack` entries before merge.
4. **Inspect feature decisions:** Use `cargo hakari explain` when unexpected features enter a workspace target.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `315` stars, `28` forks, and `29` open issues on `guppy-rs/guppy` (`Apache-2.0` and `MIT`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **Incremental build speedup:** `Unmeasured` inside the Sharbh benchmark harness (`internal-tools/benchmarks` exists upstream).

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **`vendored-libgit2` build dependency:** Root workspace pulls `cargo 0.102.0` with `vendored-libgit2`, adding C compilation weight to `cargo-guppy` builds.
* **`no_std` friction (`#828`, open `2026-10-22`):** Published `workspace-hack` stubs lack `no_std` compatibility for bare-metal crates.
* **Missing root `SECURITY.md`:** No dedicated vulnerability disclosure file at repository root.

---

## Architectural Trade-offs and Limitations

* **Faster local rebuilds vs. wider feature sets:** Unifying features across all workspace crates eliminates rebuild thrash but can compile extra optional code into smaller binaries.
* **Heavy `cargo` crate dependency:** Linking `cargo 0.102.0` tracks upstream internals accurately at the cost of slower tool installation from source.
* **Extra manifest churn:** Every `Cargo.toml` edit across `40+` crates requires keeping `workspace-hack` synchronized.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Dual **`Apache-2.0`** and **`MIT`**, `edition = "2024"`. | Pulls heavy `cargo 0.102.0` + `vendored-libgit2`. |
| Active (`2027-01-01`), `0` GHSAs, `determinator`. | `workspace-hack` touches every member manifest. |

| Opportunities | Threats |
| :--- | :--- |
| Cuts incremental rebuilds in `44`-crate workspaces. | Cargo native feature unification reduces need. |
| `target-spec` reused across Rust build tools. | Extra unified features inflate minimal binaries. |

* **Strategic takeaway:** Keep **`cargo-hakari`** strictly as an optional **`Interop`** workspace accelerator; avoid linking `workspace-hack` into shipped minimal binaries if unused features increase attack surface.

---

## Competitive Positioning and TCO

| Dimension | cargo-hakari (`0.9.40`) | cargo-shear (`v1.14.1`) | cargo-workspaces (`v0.4.2`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`) | Rust (`edition = "2024"`) | Rust | Pure Rust |
| Primary role | Feature unification hack | Unused dep linter | Monorepo release CLI | Local-first ADE |
| Published GHSAs | `0` | `0` | Refer to dossier | N/A |

* **Operational TCO:** `$0` dual-permissive license; CI verification (`cargo hakari verify`) adds minor manifest maintenance balanced by faster rebuilds.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Eliminates repeated dependency recompilation across `40+`-crate Rust monorepos.
* **Security engineer:** Audits whether unified features accidentally activate unwanted crypto or network dependencies.
* **SRE / operator:** Uses `tools/determinator` and `cargo hakari verify` to keep CI caches warm and consistent.
* **Developer:** Switches between `cargo check`, `cargo test`, and `cargo clippy` without full dependency rebuilds.
* **Switching costs and lock-in:** Low — `cargo hakari disable` and deleting `workspace-hack` restores standard Cargo behavior cleanly; churn triggers include `no_std` friction (`#828`) or native Cargo cache improvements.

---

## STRIDE Threat Model

| Category | Risk in cargo-hakari (`0.9.40`) | Mitigation in Sharbh (`srx` CI) |
| :--- | :--- | :--- |
| **Spoofing** | Stale `workspace-hack` masks missing feature | Run `cargo hakari verify` in PR gates |
| **Tampering** | Interrupted write leaves corrupt `Cargo.toml` | `atomicwrites 0.4.4` performs atomic rename |
| **Repudiation** | Unreviewed manifest edits via `manage-deps` | Require signed commits on `Cargo.toml` |
| **Information Disclosure** | Extra feature activates debug/logging endpoints | Exclude security-sensitive crates via config |
| **Denial of Service** | `vendored-libgit2` slows source installs | Install pinned prebuilt release binaries |
| **Elevation of Privilege** | Unified optional feature widens binary surface | Audit final release features with `cargo tree` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Stale `workspace-hack` breaks rebuild speed | Low | High | Slower developer loop | `cargo hakari verify` | Re-run `cargo hakari generate` |
| Unwanted feature pulled into release binary | Medium | Medium | Larger binary or extra code | `cargo tree -e features` | Add crate to `final-excludes` |
| `no_std` crate fails to build (`#828`) | Low | Low | Embedded target error | Target CI check | Exclude `no_std` member from hack |
| `cargo 0.102.0` compile lag during install | Low | Medium | One-time setup delay | Tool build log | Use prebuilt release artifact |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Large Rust monorepo teams (Oxide, Nextest, Sui/Aptos-style workspaces) losing time to rebuilds. |
| **Positioning & Messaging** | Automated `workspace-hack` generator backed by `guppy` for faster Cargo iteration. |
| **Distribution & Acquisition Channels** | Distributed via crates.io (`cargo-hakari`), `guppy-rs/guppy` (`315` stars), and docs.rs. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); maintained actively by Oxide/Rain community. |
| **Sales Motion & Adoption Loop** | Adopted when monorepo rebuild times cross painful thresholds; spreads via `nextest` ecosystem. |
| **Ecosystem, Partnerships & Moats** | Reusable `guppy`, `target-spec`, and `determinator` libraries with `2027-01-01` velocity. |
| **Retention, Expansion & Risks** | Strong loyalty in big workspaces; native Cargo improvements slowly reduce urgency. |

### Sharbh Counter-GTM Playbook

* **Optional monorepo accelerator:** Document `cargo-hakari` as opt-in **`Interop`** without forcing `workspace-hack` onto external contributors.
* **Verify minimal release builds:** Check `cargo tree -e features` on release binaries so unified dev features never bloat `srxd`.
* **Reuse `target-spec` concepts:** Study `target-spec` evaluation when designing Sharbh's own cross-target workspace checks.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-hakari Effective Today

* Actively maintained dual-permissive (**`Apache-2.0`** and **`MIT`**) `edition = "2024"` Rust toolkit (`315` stars, `0.9.40`, `0` GHSAs) automating `workspace-hack` feature unification with `atomicwrites` and `target-spec`.

### 2. How Sharbh Outperforms or Uses It

* **Optional build-time `Interop`:** Accelerates large workspace iteration without adding any runtime dependency to Sharbh binaries.
* **Zero feature-leak releases:** Keeps Track A release artifacts strictly feature-minimal via `cargo xtask` checks.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Linking `cargo` and `vendored-libgit2` C code into routine developer tools.
* Silently broadening release binary feature flags through dev-time unification.
* `no_std` incompatibility in generated stub crates (`#828`).

---

## Primary Sources

* [guppy-rs/guppy Repository (Apache-2.0 / MIT)](https://github.com/guppy-rs/guppy)
* [cargo-hakari Documentation](https://docs.rs/cargo-hakari)
* [cargo-hakari `0.9.40` Release Notes](https://github.com/guppy-rs/guppy/releases/tag/cargo-hakari-0.9.40)
* [Issue `#828`: Make published `workspace-hack` stub `no_std`](https://github.com/guppy-rs/guppy/issues/828)

---

## Cross-References

* [cargo-shear Dossier](../cargo-shear/README.md)
* [cargo-workspaces Dossier](../cargo-workspaces/README.md)
* [cargo-sweep Dossier](../cargo-sweep/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
