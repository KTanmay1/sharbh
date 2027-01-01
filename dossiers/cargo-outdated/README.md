# cargo-outdated

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [kbknapp/cargo-outdated](https://github.com/kbknapp/cargo-outdated)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.98.0"`) outdated Cargo dependency reporter (embedded `cargo 0.101.0`, `git2-curl 0.22.0`, `clap 4.1.4`, `semver 1.0.0`, `tabwriter 1.2.1`, `tempfile 3.6`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-outdated** (`kbknapp/cargo-outdated`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `kbknapp/cargo-outdated` | SPDX `MIT` | release `v0.20.0` | stars `1436` | pushed `2026-12-17` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo outdated` displaying semver-compatible and breaking updates across Cargo workspaces. |
| **TUI** | None | Static aligned terminal table (`tabwriter 1.2.1`) and JSON output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,436` stars, `114` forks, `72` open issues, and `4` open PRs on `kbknapp/cargo-outdated` (`master` branch, HEAD `2a8513512b` committed and pushed `2026-12-17`, `#456` rewrite absolute workspace paths).
* **Verified releases:** Latest **`v0.20.0`** (`2026-11-23`), after `v0.19.0` (`2026-04-14`), `v0.18.0` (`2025-10-27`), and `v0.17.0` (`2025-03-13`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Embedded `cargo 0.101.0` resolver:** Reuses Cargo's real dependency resolution engine against a cloned temporary manifest to report exact compatible vs. latest versions.
* **Absolute workspace path fix (`#456`, `2026-12-17`):** Rewrites absolute path dependencies when constructing the temporary workspace project in `tempfile 3.6`.
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.98.0"`):** High MSRV driven directly by tracking the latest `cargo 0.101.0` library crate.
* **Permissive `MIT` license (`LICENSE-MIT`):** Cleanly inside Sharbh's Cargo license allowlist (`AGENTS.md` Section 1).
* **Multi-format reporting (`tabwriter 1.2.1`, `serde_json 1.0.56`):** Outputs human-readable tables or structured JSON for CI drift dashboards.
* **Heavy native networking stack (`git2-curl 0.22.0`, optional `vendored-openssl`):** Pulls `libgit2`/`curl`/TLS crates transitively through `cargo 0.101.0`.
* **Read-only workspace posture:** Runs resolution in a scratch directory (`tempfile 3.6`) without mutating real `Cargo.toml` or `Cargo.lock` files.
* **Strict repo formatting & typos checks:** Ships `.typos.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `bors.toml`, and `justfile`.
* **Complement to `cargo-edit` (`cargo upgrade --dry-run`):** Focuses solely on read-only reporting of both direct and transitive drift (`-R` root deps only).
* **Zero runtime linkage:** Pure developer/CI hygiene CLI; never shipped in Sharbh binaries.
* **Why Sharbh uses it as Interop:** Sharbh manages workspace upgrades deliberately via reviewed PRs and `srx-xtask`; **`cargo-outdated`** serves as an optional read-only **`Interop`** report CLI.

```mermaid
flowchart LR
    WS["Workspace Cargo.toml + Cargo.lock"] --> CO["cargo outdated v0.20.0 (cargo 0.101.0)"]
    CO --> Tmp["tempfile 3.6 Temp Clone (#456 Path Rewrite)"]
    Tmp --> Res["Resolve Latest & Compat SemVer"]
    Res --> Out["tabwriter Table / JSON Drift Report"]
    Sharbh["Sharbh / srx-xtask (Read-Only Interop)"] --> CO
```

---

## Release Notes and Feature Evolution

* **`v0.20.0` (`2026-11-23`, `master` `2a8513512b` `2026-12-17`, `1,436` stars, `MIT`):** Upgraded embedded `cargo 0.101.0` (`rust-version = "1.98.0"`), followed by `#456` path-rewrite fix on `master`.
* **Steady semiannual cadence:** Followed `v0.19.0` (`2026-04-14`), `v0.18.0` (`2025-10-27`), and `v0.17.0` (`2025-03-13`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags parsed via `clap 4.1.4` (`--workspace`, `--root-deps-only`, `--exit-code`, `--format json`, `--offline`, `--ignore`).
* **Trust scope:** Developer/CI read-only dependency resolver hitting crates.io indexes unless `--offline` is supplied.
* **Keybindings:** Non-interactive CLI output only.

---

## Developer Workflow Analysis

1. **Run periodic read-only sweeps:** Execute `cargo outdated --workspace --root-deps-only --format json` to track direct dependency drift without mutating lockfiles.
2. **Expect high build MSRV (`1.98.0`):** Use prebuilt CI binaries or cache compiled builds because `cargo 0.101.0` is heavy.
3. **Compare against `cargo-edit`:** Use `cargo-outdated` for read-only reporting and `cargo upgrade --dry-run` when previewing manifest edits.
4. **Watch `--exit-code` gating:** Never fail everyday PRs strictly on upstream major-version releases; pair blocking gates with `rustsec`/`cargo-deny`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,436` stars, `114` forks, `72` open issues, and `4` open PRs on `kbknapp/cargo-outdated` (`MIT`).
* **Resolution latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **MSRV:** `rust-version = "1.98.0"` (`cargo 0.101.0`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Heavy `cargo 0.101.0` + `git2-curl` tree:** Increases build time, native OpenSSL surface, and MSRV (`1.98.0`).
* **Temp-workspace edge cases:** Absolute path deps (`#456`) and complex patch tables periodically fail inside temporary clones.
* **No vulnerability context:** Reports version numbers only — pair with `rustsec` / `cargo-audit` for security prioritization.

---

## Architectural Trade-offs and Limitations

* **Accurate `cargo` crate resolution vs. heavy compile cost:** Embedding `cargo 0.101.0` matches exact Cargo semantics at the cost of huge dependencies and `1.98.0` MSRV.
* **Read-only reporting vs. automated upgrades:** Safer for audits, yet requires another tool (`cargo-edit` or Renovate/Dependabot) to apply updates.
* **Online index dependency:** Requires network access to crates.io unless `--offline` is passed with pre-cached indexes.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `1,436` stars, `0` GHSAs, read-only. | Heavy `cargo 0.101.0` + `git2-curl` deps. |
| Exact Cargo resolution; JSON; `#456` path fix. | `1.98.0` MSRV; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Clean scheduled drift dashboard input for Sharbh. | Overlap with `cargo-edit` & Dependabot. |
| Scratch-dir clone keeps repos untouched. | High `72` open issues on workspace edge cases. |

* **Strategic takeaway:** Keep **`cargo-outdated`** as an optional read-only **`Interop`** report CLI; keep `cargo-deny` and `rustsec` authoritative for security gates.

---

## Competitive Positioning and TCO

| Dimension | cargo-outdated (`v0.20.0`) | cargo-edit (ref) | cargo-workspaces (`v0.4.2`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`Apache-2.0`** and **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`, `1.98`) | Rust (`edition = "2024"`, `1.97`) | Rust (`edition = "2018"`, `1.85`) | Pure Rust |
| Primary role | Read-only drift reporter | `upgrade` / `set-version` CLI | Workspace publish manager | Local-first ADE |
| Open issues / PRs | `72` / `4` | N/A | `25` / `4` | N/A |

* **Operational TCO:** `$0` **`MIT`** license; low friction when run periodically from cached CI binaries.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Generates weekly JSON reports of lagging direct and transitive Rust crates across monorepo workspaces.
* **Developer:** Checks whether a crate update is semver-compatible or breaking before bumping `Cargo.toml`.
* **Security engineer:** Spots abandoned stale crates lagging years behind current releases.
* **SRE / operator:** Tracks `rust-version = "1.98.0"` build requirements inside maintenance CI runners.
* **Switching costs and lock-in:** Negligible — zero changes to manifests or lockfiles; migration friction is tiny, and churn triggers include slow `cargo 0.101.0` builds or overlap with `cargo-edit`.

---

## STRIDE Threat Model

| Category | Risk in cargo-outdated (`v0.20.0`) | Mitigation in Sharbh (`srx` / Hygiene CI) |
| :--- | :--- | :--- |
| **Spoofing** | Poisoned index reports bogus latest crate | Query official HTTPS crates.io index |
| **Tampering** | Temp-clone flaw hits absolute local paths | Pin **`>= v0.20.0`** (`#456` fix on `master`) |
| **Repudiation** | Unrecorded offline index shows stale state | Log index timestamp alongside JSON output |
| **Information Disclosure** | Private crate names sent to public index | Exclude private registries or run `--offline` |
| **Denial of Service** | Compiling `cargo 0.101.0` slows runners | Run on scheduled job with cached binary |
| **Elevation of Privilege** | Embedded `git2-curl`/OpenSSL surface | Update regularly; isolate audit runners |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Absolute path dep fails clone | Low | Medium | Broken drift report | CLI error | Apply `#456` fix |
| `1.98.0` MSRV blocks install | Low | Medium | Failed CI install | `rustc` error | Use newer toolchain or prebuilt bin |
| `vendored-openssl` build error | Low | Low | Linux install fail | Build error | Use cached binary / system TLS |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track `kbknapp/cargo-outdated` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust workspace maintainers and platform teams monitoring dependency freshness. |
| **Positioning & Messaging** | Fast read-only Cargo subcommand reporting outdated direct and transitive dependencies. |
| **Distribution & Acquisition Channels** | Distributed via `kbknapp/cargo-outdated` (`1,436` stars) and crates.io (`v0.20.0`). |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); community-maintained. |
| **Sales Motion & Adoption Loop** | Long-standing Rust staple alongside `cargo-edit` and `cargo-audit`. |
| **Ecosystem, Partnerships & Moats** | Accurate embedded `cargo` resolution and scratch-directory isolation. |
| **Retention, Expansion & Risks** | Steady usage (`1,436` stars); faces overlap from `cargo upgrade --dry-run` and Dependabot. |

### Sharbh Counter-GTM Playbook

* **Separate drift from security:** Pair read-only `cargo-outdated` reporting with blocking `rustsec` / `cargo-deny` gates.
* **Keep hot PRs light:** Schedule `cargo-outdated` weekly rather than compiling `cargo 0.101.0` on every PR.
* **Preserve workspace immutability:** Run scratch-dir checks so lockfiles change only via reviewed commits.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-outdated Effective Today

* Reliable **`MIT`** read-only Rust drift reporter (`1,436` stars, `v0.20.0`, `0` GHSAs) using embedded `cargo 0.101.0` inside isolated `tempfile 3.6` clones (`#456`) with `tabwriter` and JSON output.

### 2. How Sharbh Outperforms or Uses It

* **Scheduled hygiene `Interop`:** Surfaces dependency staleness cleanly without mutating `Cargo.toml` or adding runtime dependencies to `srxd`.
* **Security-first gating:** Prioritizes upgrades via `rustsec` advisories instead of chasing every version bump blindly.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Heavy `cargo 0.101.0` / `git2-curl` dependency bloat inflating MSRV (`1.98.0`) and compile time.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [kbknapp/cargo-outdated Repository (MIT)](https://github.com/kbknapp/cargo-outdated)
* [cargo-outdated `v0.20.0` Release Notes](https://github.com/kbknapp/cargo-outdated/releases/tag/v0.20.0)
* [cargo-outdated `Cargo.toml`](https://github.com/kbknapp/cargo-outdated/blob/master/Cargo.toml)

---

## Cross-References

* [cargo-edit Dossier](../cargo-edit/README.md)
* [cargo-workspaces Dossier](../cargo-workspaces/README.md)
* [cargo-geiger Dossier](../cargo-geiger/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)