# cargo-workspaces

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [pksunkara/cargo-workspaces](https://github.com/pksunkara/cargo-workspaces)
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2018"`, `rust-version = "1.85"`) workspace release manager (`cargo-workspaces`, `cargo-ws`, `tame-index 0.9.0`, `toml_edit 0.19.10`, `clap ~3.1.12`, `cargo_metadata 0.13.1`, `semver 0.11`, `dialoguer 0.9.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-workspaces** (`pksunkara/cargo-workspaces`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `pksunkara/cargo-workspaces` | SPDX `MIT` | release `v0.4.2` | stars `608` | pushed `2026-01-17` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships both `cargo-workspaces` and `cargo-ws` (`version`, `publish`, `exec`, `changed`, `list`, `plan`, `create`). |
| **TUI** | None | Interactive prompts via `dialoguer 0.9.0` only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `608` stars, `57` forks, `25` open issues, and `4` open PRs on `pksunkara/cargo-workspaces` (`master` branch, HEAD `41657116ce` committed and pushed `2026-01-17`, `#211` stack-overflow fix).
* **Verified releases:** Latest **`v0.4.2`** (`2025-12-03`), after `v0.4.1` (`2025-09-04`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Lerna-style Cargo workspace orchestration:** Provides `version`, `publish`, `changed`, `plan`, `exec`, and `list` commands across multi-crate Rust monorepos (`cargo-workspaces` / `cargo-ws`).
* **Topological publish ordering:** Computes dependency DAGs from `cargo_metadata 0.13.1` to bump and publish crates in valid order to crates.io.
* **Sparse/Git index lookup (`tame-index 0.9.0`):** Checks already-published versions quickly using `tame-index` (`git`, `sparse`) before invoking `cargo publish`.
* **Stack-overflow fix (`#211`, `2026-01-17`):** Resolved infinite recursion when accidentally following non-workspace dependencies shadowing workspace crate names.
* **Safe TOML version edits (`toml_edit 0.19.10`):** Updates workspace crate versions and intra-workspace path dependencies while preserving formatting.
* **Permissive `MIT` license (`LICENSE`):** Cleanly inside Sharbh's Cargo allowlist (`AGENTS.md` Section 1).
* **Aging dependency stack (`edition = "2018"`):** Pins older major releases (`clap ~3.1.12`, `cargo_metadata 0.13.1`, `semver 0.11`, `toml_edit 0.19.10`, `tame-index 0.9.0`, `oclif 0.4.0`).
* **Optional vendored OpenSSL (`openssl 0.10`):** Available for Linux static builds when TLS libs are absent.
* **Signal handling (`ctrlc 3.4.1`) & LTO thin profile:** Handles interrupted publish batches safely and compiles compact binaries.
* **Snapshot test coverage (`insta 1.32.0`, `assert_cmd 2.1`, `serial_test 2.0.0`):** Validates CLI plan/version outputs cleanly against `fixtures/`.
* **Why Sharbh uses it as Interop:** Sharbh locks a unified single `VERSION` via pure-Rust `srx-xtask` (`cargo xtask release prepare`); **`cargo-workspaces`** serves strictly as an optional external **`Interop`** reference for independent-version Cargo monorepos.

```mermaid
flowchart LR
    WS["Multi-Crate Cargo Workspace"] --> CW["cargo-workspaces v0.4.2 (cargo-ws)"]
    CW --> DAG["cargo_metadata 0.13 + Topo Plan"]
    DAG --> Idx["tame-index 0.9 (sparse/git) Check"]
    Idx --> Pub["toml_edit Bump + Ordered Publish"]
    Sharbh["Sharbh / srx-xtask (Single-VERSION Core)"] --> CW
```

---

## Release Notes and Feature Evolution

* **`v0.4.2` (`2025-12-03`, `master` `41657116ce` `2026-01-17`, `608` stars, `MIT`):** Current tagged release; `master` adds `#211` stack-overflow fix for shadowed non-workspace dependency names.
* **Slow maintenance cadence:** Preceded by `v0.4.1` (`2025-09-04`), with nearly a full year since the last `master` commit (`2026-01-17`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `[workspace.metadata.workspaces]` in `Cargo.toml`, CLI flags (`--from-git`, `--exact`, `--publish-as-is`, `--no-verify`, `--yes`), and crates.io tokens.
* **Trust scope:** Executes `cargo publish`, Git commits/tags, and arbitrary `exec` commands across workspace crates; never pass `--no-verify` inside Sharbh workflows.
* **Keybindings:** Interactive selection prompts via `dialoguer 0.9.0` only.

---

## Developer Workflow Analysis

1. **Use `srx-xtask` inside Sharbh:** Sharbh maintains unified SemVer from `VERSION` with SSH-signed tags; keep `cargo-workspaces` strictly for external monorepos.
2. **Watch `#211` shadowed dep bug:** Prefer `>= 41657116ce` when running `cargo-workspaces` on complex workspaces with external crates matching internal names.
3. **Preview with `plan` / `changed`:** Inspect topological release order before running live `publish` operations.
4. **Never pass `--no-verify` or `--no-gpg-sign`:** Override default convenience flags to keep release verification and SSH commit signing intact.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `608` stars, `57` forks, `25` open issues, and `4` open PRs on `pksunkara/cargo-workspaces` (`MIT`).
* **Plan/publish latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Freshness signal:** Last commit `2026-01-17` (nearly 12 months before `2027-01-01`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Aging dependency crates:** `edition = "2018"`, `clap ~3.1.12`, `semver 0.11`, `cargo_metadata 0.13.1`, and `openssl 0.10` lag modern Rust baselines significantly.
* **Crates.io publishing blast radius:** Misconfigured flags (`--yes`, `--no-verify`) can publish broken or unsigned releases irreversibly to crates.io.
* **Slower 2026 activity:** Last `master` commit dates to `2026-01-17` (`#211`).

---

## Architectural Trade-offs and Limitations

* **Turnkey Lerna-style monorepo DX vs. older dependency stack:** Easy one-command workspace versioning traded against stale `edition = "2018"` / `clap 3` internals.
* **Multi-crate publish automation vs. Sharbh single-`VERSION` model:** Sharbh prefers deterministic `srx-xtask` synchronization and SSH-signed release tags over interactive `dialoguer` prompts.
* **Partial-failure recovery:** Mid-batch `cargo publish` failures leave earlier crates published on crates.io permanently.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `608` stars, `0` GHSAs, `tame-index`. | Aging deps (`edition = "2018"`, `clap 3`, `semver 0.11`). |
| Topo publish DAG, `plan`/`changed`, `insta` tests. | Quiet since `2026-01-17`; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Reference UX for external monorepo releases. | Partial publish failures leave skew on crates.io. |
| `#211` reminds Sharbh to guard graph cycles. | Ecosystem migration toward `cargo-release`/`release-plz`. |

* **Strategic takeaway:** Keep **`cargo-workspaces`** strictly as optional external **`Interop`**; Sharbh standardizes releases inside pure-Rust `srx-xtask` (`VERSION` + SSH-signed tags).

---

## Competitive Positioning and TCO

| Dimension | cargo-workspaces (`v0.4.2`) | cargo-outdated (`v0.20.0`) | cargo-sweep (`v0.8.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MIT`** | **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2018"`, `1.85`) | Rust (`edition = "2024"`, `1.98`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Workspace version/publish | Read-only drift reporter | Stale `target/` cleaner | Local-first ADE |
| Last push | `2026-01-17` | `2026-12-17` | `2026-12-18` | Active |

* **Operational TCO:** `$0` **`MIT`** license; low upfront cost, though aging dependencies and partial-publish risk warrant care in production release CI.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Publishes multi-crate Rust workspaces in topological order with `tame-index` checks.
* **Developer:** Runs `cargo ws exec` or `cargo ws changed` across affected monorepo crates.
* **SRE / operator:** Previews release plans (`plan`) before cutting immutable tags and crates.io uploads.
* **Security engineer:** Keeps publish tokens scoped tightly and blocks `--no-verify` / unsigned release tags.
* **Switching costs and lock-in:** Low — standard `Cargo.toml` metadata (`[workspace.metadata.workspaces]`) migrates easily to `cargo-release` or `release-plz`; migration friction is minor, and churn triggers include quiet 2026 maintenance and older `clap 3` / `semver 0.11` deps.

---

## STRIDE Threat Model

| Category | Risk in cargo-workspaces (`v0.4.2`) | Mitigation in Sharbh (`srx` / Release Ops) |
| :--- | :--- | :--- |
| **Spoofing** | Unsigned release commit/tag bypasses review | Enforce SSH-signed commits & tags (`tag.gpgsign`) |
| **Tampering** | `--no-verify` skips publish verification | Forbid `--no-verify` inside release workflows |
| **Repudiation** | Interactive prompts mask automated audit trail | Drive releases via declarative `srx-xtask` |
| **Information Disclosure** | Crates.io publish token exposed to `exec` | Isolate tokens strictly outside child commands |
| **Denial of Service** | Shadowed dep recursion crashes CLI (`#211`) | Track visited nodes; apply `#211` fix |
| **Elevation of Privilege** | `cargo ws exec` runs arbitrary shell commands | Sandbox and review batch command executions |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Mid-batch `cargo publish` fails | High | Medium | Irreversible version skew | Exit code / index check | Fix crate and re-run remaining DAG |
| Shadowed dep stack overflow (`#211`) | Low | Low | Crashed `ws` command | Panic/stack overflow | Build from `41657116ce+` |
| Stale `semver 0.11` / `openssl 0.10` bug | Low | Medium | Build or parse error | `cargo audit` / CI | Migrate to `cargo-release` / `srx-xtask` |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track `pksunkara/cargo-workspaces` issues |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust monorepo maintainers migrating from JS/TS Lerna-style multi-package workflows. |
| **Positioning & Messaging** | Lerna-inspired versioning, change detection, and topological publishing for Cargo workspaces. |
| **Distribution & Acquisition Channels** | Distributed via `pksunkara/cargo-workspaces` (`608` stars) and crates.io (`v0.4.2`). |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); solo/community maintained. |
| **Sales Motion & Adoption Loop** | Familiar `cargo ws` UX attracts teams managing multi-crate SDKs. |
| **Ecosystem, Partnerships & Moats** | Early mover using `tame-index` sparse checks and `insta` CLI snapshots. |
| **Retention, Expansion & Risks** | Niche stability; slower 2026 velocity and aging deps shift newer teams toward `cargo-release` / `release-plz`. |

### Sharbh Counter-GTM Playbook

* **Unified `VERSION` + `srx-xtask`:** Sharbh avoids interactive publish drift via single-source `VERSION` sync and SSH-signed tags.
* **Zero `--no-verify` shortcuts:** Enforce strict pre-release checks before any package leaves the repo.
* **Cycle/shadow safety:** Guard workspace DAG traversals explicitly against shadowed external crate names (`#211`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-workspaces Effective Today

* Clean **`MIT`** Lerna-style Rust monorepo CLI (`608` stars, `v0.4.2`, `0` GHSAs) featuring topological publishing, `tame-index 0.9.0` sparse index checks, `insta` snapshots, and `#211` recursion fix.

### 2. How Sharbh Outperforms or Uses It

* **External monorepo `Interop`:** Serves strictly as a reference/optional tool for multi-version external workspaces while Sharbh uses pure-Rust `srx-xtask`.
* **Stronger release assurance:** Enforces SSH-signed commits/tags, zero `--no-verify`, and single-source `VERSION` synchronization.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Aging `edition = "2018"` / `clap 3` / `semver 0.11` / `openssl 0.10` dependency stack.
* Quiet 2026 release velocity and missing root `SECURITY.md` disclosure file.

---

## Primary Sources

* [pksunkara/cargo-workspaces Repository (MIT)](https://github.com/pksunkara/cargo-workspaces)
* [cargo-workspaces `v0.4.2` Release Notes](https://github.com/pksunkara/cargo-workspaces/releases/tag/v0.4.2)
* [cargo-workspaces `Cargo.toml`](https://github.com/pksunkara/cargo-workspaces/blob/master/cargo-workspaces/Cargo.toml)

---

## Cross-References

* [cargo-release Dossier](../cargo-release/README.md)
* [cargo-outdated Dossier](../cargo-outdated/README.md)
* [cargo-sweep Dossier](../cargo-sweep/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)