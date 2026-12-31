# actionlint

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [rhysd/actionlint](https://github.com/rhysd/actionlint) ([actionlint Docs](https://rhysd.github.io/actionlint/))
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE.txt`)
* **Language / Stack:** **Go** (`1.25.0`) static checker for GitHub Actions workflows (`go.yaml.in/yaml/v4`, `robfig/cron/v3`, `expr_insecure.go`, optional `shellcheck`/`pyflakes`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **actionlint** (`rhysd/actionlint`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `rhysd/actionlint` | SPDX `MIT` | release `v1.7.12` | stars `4521` | pushed `2026-07-16` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `actionlint` binary checks `.github/workflows/*.{yml,yaml}` with text, JSON, or custom templates. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop shell. |
| **IDE** | None | No first-party IDE plugin (community wrappers consume CLI output). |
| **Web** | Partial | Ships WebAssembly `playground/` for browser workflow checks. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `4,521` stars, `320` forks, `227` open issues, and `69` open PRs on `rhysd/actionlint` (`main` branch, HEAD `011a6d15e7` committed `2026-04-19`, pushed `2026-07-16`).
* **Verified releases:** Latest **`v1.7.12`** (`2026-03-30`), after `v1.7.11` (`2026-02-14`), `v1.7.10` (`2025-12-30`), and `v1.7.9` (`2025-11-21`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `.pre-commit-hooks.yaml`, `.goreleaser.yaml`, `fuzz/`, and `Dockerfile`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Workflow expression parser and type checker (`expr_parser.go`, `expr_type.go`, `expr_sema.go`):** Validates `${{ ... }}` expressions, property lookups, and function signatures offline before pushing workflows.
* **Expression injection detection (`expr_insecure.go`):** Flags untrusted GitHub event contexts interpolated directly into `run:` shell scripts.
* **YAML 1.2.2 anchor support (`go.yaml.in/yaml/v4 v4.0.0-rc.3`, `v1.7.10`):** Parses `&anchor` and `*anchor` reuse nodes cleanly inside workflow definitions.
* **Schedule timezone and `case()` support (`v1.7.12`, `v1.7.11`):** Adds `on.schedule` `timezone` validation (`robfig/cron/v3 v3.0.1`) in `v1.7.12` and `${{ case() }}` expressions in `v1.7.11`.
* **Runner label checks (`v1.7.9`, `rule_runner_label.go`):** Validates runner matrices including `ubuntu-slim` labels added in `v1.7.9`.
* **Security and permission rules (`rule_permissions.go`, `rule_credentials.go`, `rule_deprecated_commands.go`):** Checks `permissions:` scopes, credential exposure patterns, and removed runner commands.
* **External linter delegation (`rule_shellcheck.go`, `rule_pyflakes.go`):** Shells out optionally to `shellcheck` and `pyflakes` to lint inline bash and Python `run:` blocks.
* **Glob and documentation helpers (`bmatcuk/doublestar/v4 v4.10.0`, `yuin/goldmark v1.7.17`, `mattn/go-shellwords v1.0.12`):** Validates path filters, workflow markdown inputs, and quoted shell arguments.
* **Concurrency and fuzz coverage (`golang.org/x/sync v0.20.0`, `fuzz/`):** Checks workflow files concurrently and maintains fuzz targets against malformed inputs.
* **Distribution hygiene (`.pre-commit-hooks.yaml`, `.goreleaser.yaml`, `Dockerfile`, `playground/`):** Covers local hooks, reproducible Go releases, containers, and Wasm playground checks.
* **Why Sharbh uses it as Interop:** **`actionlint`** complements pure-Rust **`zizmor`** strictly as an optional external Go CI-syntax **`Interop`** verifier for GitHub Actions workflows.

```mermaid
flowchart LR
    Yaml[".github/workflows/*.yml"] --> Parse["go.yaml.in/yaml/v4 (v1.7.12)"]
    Parse --> Rules["expr_type / expr_insecure / permissions / cron"]
    Rules --> Ext["Optional shellcheck / pyflakes"]
    Ext --> Out["Diagnostics / SARIF / JSON"]
    Sharbh["Sharbh / srx-verify (CI Lint Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v1.7.12` (`2026-03-30`, `main` `011a6d15e7`, `4,521` stars, `MIT`):** Added validation for `timezone` in `on.schedule` cron entries.
* **Rapid 2025–2026 evolution:** Followed `v1.7.11` (`2026-02-14`, `${{ case() }}`), `v1.7.10` (`2025-12-30`, YAML anchors/aliases), and `v1.7.9` (`2025-11-21`, `ubuntu-slim`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `.github/actionlint.yaml` (`self-hosted-runner`, `ignore-patterns`, `config-variables`), CLI flags (`-color`, `-format`, `-ignore`, `-shellcheck`, `-pyflakes`), and `.pre-commit-hooks.yaml`.
* **Trust scope:** Read-only YAML analysis by default; optional `shellcheck` and `pyflakes` integrations spawn external subprocesses found on `PATH`.
* **Keybindings:** None; non-interactive CLI linter.

---

## Developer Workflow Analysis

1. **Lint workflows locally:** Run `actionlint` against `.github/workflows/` before committing CI edits.
2. **Pair with `zizmor`:** Run pure-Rust `zizmor` for deep security auditing alongside `actionlint` schema and type checks.
3. **Disable missing external tools cleanly:** Pass `-shellcheck=` or pin verified binaries inside CI containers.
4. **Enforce in pre-commit or CI:** Gate workflow PRs on zero `actionlint` errors.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `4,521` stars, `320` forks, `227` open issues, and `69` open PRs on `rhysd/actionlint` (`MIT`).
* **Lint latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Go CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `rhysd/actionlint`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Pre-release YAML parser dep (`go.yaml.in/yaml/v4 v4.0.0-rc.3`):** Depends on a release-candidate YAML v4 module for anchor handling.
* **Syntax vs. security scope:** Catches `expr_insecure.go` script injections well, yet misses deeper supply-chain flaws (unpinned SHAs, artifact poisoning) covered by `zizmor`.

---

## Architectural Trade-offs and Limitations

* **Go static binary vs. pure-Rust stack:** Fast single-binary distribution, yet outside Sharbh's pure-Rust workspace (paired alongside Rust `zizmor`).
* **Optional `shellcheck`/`pyflakes` delegation vs. built-in checks:** Reuses mature external analyzers, yet introduces `PATH` dependency drift.
* **Rule completeness vs. GitHub Actions velocity:** Needs frequent releases (`v1.7.9`–`v1.7.12`) to track new runner labels and expression functions.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `4,521` stars, `0` GHSAs, fast Go CLI. | External `shellcheck`/`pyflakes` optional deps. |
| Catches expression injection, types, cron, anchors. | `227` open issues, no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Pairs seamlessly with Rust `zizmor` in CI. | GitHub Actions syntax churn lags releases. |
| Wasm `playground/` enables zero-install checks. | `yaml/v4 v4.0.0-rc.3` pre-release stability. |

* **Strategic takeaway:** Keep **`actionlint`** strictly as an optional external Go workflow-syntax **`Interop`** verifier alongside Rust **`zizmor`**.

---

## Competitive Positioning and TCO

| Dimension | actionlint (`v1.7.12`) | zizmor (`v1.29.x`) | poutine (`v1.1.x`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MIT`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.25.0`) | Rust | Go | Pure Rust |
| Primary role | GHA workflow syntax/type | GHA security auditor | CI/CD supply-chain scan | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` `MIT` license; eliminates slow push-and-pray GitHub Actions debugging cycles.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Catches broken `needs:`, matrix keys, runner labels, and cron timezones before pushing CI changes.
* **SRE / operator:** Flags `expr_insecure.go` shell-injection paths across shared reusable workflows.
* **Developer:** Validates workflow YAML edits locally in milliseconds without burning CI runner minutes.
* **Switching costs and lock-in:** Zero — reads standard `.github/workflows/` YAML files with an optional `.github/actionlint.yaml`; migration friction is zero, and churn triggers include adopting native GitHub workflow validators or pure-Rust `zizmor` coverage.

---

## STRIDE Threat Model

| Category | Risk in actionlint (`v1.7.12`) | Mitigation in Sharbh (`srx` / CI Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Altered external `shellcheck` or `pyflakes` on `PATH` | Pin verified container toolchains |
| **Tampering** | Malformed YAML exploits parser edge case | Run `actionlint` against pinned `v1.7.12+` |
| **Repudiation** | Workflow merged without lint check | Require CI status gate on `.github/workflows/` |
| **Information Disclosure** | Inline secrets pasted into workflow YAML | Pair with secret scanning and `zizmor` |
| **Denial of Service** | Anchor expansion bomb in untrusted YAML | Rely on fuzz-tested `yaml/v4` limits and timeouts |
| **Elevation of Privilege** | Script injection missed if linter skipped | Combine `actionlint` + `zizmor` in required gates |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Missed security issue outside syntax scope | High | Medium | Compromised CI workflow | Complementary `zizmor` scan | Enforce both `actionlint` and `zizmor` |
| New GHA syntax triggers false positive | Low | Medium | Blocked workflow PR | Error output | Upgrade `actionlint` or scope `ignore` |
| Missing `shellcheck` skips bash lint | Low | High | Unchecked shell block | Verbose flag / CI image | Install pinned `shellcheck` or document skip |
| Missing `SECURITY.md` disclosure | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Engineering teams operating GitHub Actions CI/CD across monorepos and OSS orgs. |
| **Positioning & Messaging** | Definitive static checker for GitHub Actions workflow syntax, types, and scripts. |
| **Distribution & Acquisition Channels** | Distributed via `rhysd/actionlint` (`4,521` stars), Homebrew, Go install, Docker, and pre-commit. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); authored and maintained by `rhysd`. |
| **Sales Motion & Adoption Loop** | Zero-config drop-in saves hours of broken workflow commits on day one. |
| **Ecosystem, Partnerships & Moats** | Deep type checker, `shellcheck`/`pyflakes` hooks, and Wasm playground. |
| **Retention, Expansion & Risks** | High stickiness; security auditing increasingly splits cleanly with Rust `zizmor`. |

### Sharbh Counter-GTM Playbook

* **Dual-gate hygiene:** Pair `actionlint` (syntax/types/cron) with pure-Rust `zizmor` (security/supply chain).
* **Offline static run:** Execute without ambient cloud secrets inside reproducible CI images.
* **Pure-Rust preference:** Avoid embedding Go linters inside Sharbh's Rust workspace graph.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes actionlint Effective Today

* Proven **`MIT`** Go workflow checker (`4,521` stars, `320` forks, `v1.7.12`) covering `${{ }}` type checking, `expr_insecure.go`, YAML 1.2.2 anchors (`v1.7.10`), `on.schedule` `timezone` (`v1.7.12`), `${{ case() }}` (`v1.7.11`), optional `shellcheck`/`pyflakes`, fuzzing (`fuzz/`), and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **External CI syntax `Interop`:** Catches GitHub Actions schema and expression bugs before commit without linking Go code into Sharbh.
* **Security layering:** Pairs syntax validation directly with pure-Rust `zizmor` and `poutine` supply-chain checks.
* **Deterministic tooling:** Uses pinned release binaries rather than unverified `PATH` helpers.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying on syntax linting alone without dedicated supply-chain security scanning.
* Depending on pre-release YAML parser dependencies (`v4.0.0-rc.3`) inside core runtime code.
* Missing root `SECURITY.md` disclosure policy in CI-critical verification tools.

---

## Primary Sources

* [rhysd/actionlint Repository (MIT)](https://github.com/rhysd/actionlint)
* [actionlint `v1.7.12` Release Notes](https://github.com/rhysd/actionlint/releases/tag/v1.7.12)
* [actionlint Documentation](https://rhysd.github.io/actionlint/)

---

## Cross-References

* [zizmor Dossier](../zizmor/README.md)
* [poutine Dossier](../poutine/README.md)
* [taplo Dossier](../taplo/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
