# Capslock

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [google/capslock](https://github.com/google/capslock)
* **Access & License:** Open-source permissive, **`BSD-3-Clause`** (`LICENSE`)
* **Language / Stack:** **Go** (`1.26.0`) static call-graph capability analyzer for Go dependency trees (`golang.org/x/tools v0.52.0`, `google.golang.org/protobuf v1.36.12`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Capslock** (`google/capslock`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `google/capslock` | SPDX `BSD-3-Clause` | release `v0.3.4` | stars `1203` | pushed `2026-12-15` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `capslock` binary reports package/function capabilities in text, JSON, graph, and diff modes. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE extension. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,203` stars, `55` forks, `16` open issues, and `5` open PRs on `google/capslock` (`main` branch, HEAD `ceef72d076` committed `2026-11-17`, pushed `2026-12-15`).
* **Verified releases / tags:** Latest tag **`v0.3.4`** (`2026-10-14`, `interesting: updates to classification`), after `v0.3.3`, `v0.3.2`, and `v0.3.1`.
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; **ships root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Static call-graph capability analysis (`analyzer/`, `golang.org/x/tools v0.52.0`):** Walks Go SSA call graphs from entrypoints to report which privileged APIs transitive dependencies can actually reach.
* **Curated capability taxonomy (`interesting/`):** Maps standard-library and runtime calls to categories such as `CAPABILITY_NETWORK`, `CAPABILITY_FILES`, `CAPABILITY_SYSTEM_CALLS`, `CAPABILITY_UNSAFE_POINTER`, and `CAPABILITY_REFLECT`.
* **Granularity controls (`-granularity=package`, `-granularity=function`):** Switches smoothly between high-level package risk summaries and exact call-path attribution.
* **Machine-readable diff outputs (`-output=compare`, `-output=graph`, `-output=json`, `-output=m`, `proto/`):** Diffs capability growth across dependency upgrades inside automated PR review gates.
* **Protobuf schema contract (`google.golang.org/protobuf v1.36.12`, `proto/`):** Exports typed capability graphs compatible with external policy engines.
* **Tiny dependency footprint (`fatih/color v1.19.0`, `google/go-cmp v0.7.0`, `golang.org/x/tools v0.52.0`):** Compiles cleanly with minimal third-party exposure.
* **Dedicated test corpus (`testpkgs/`, `testing/`):** Validates capability classification accuracy across synthetic Go packages and edge cases.
* **Recent `v0.3.4` classification update (`2026-10-14`):** Refines `interesting/` rules on Go `1.26.0` to stay accurate with modern stdlib APIs.
* **Root `SECURITY.md` hygiene:** Ships an explicit vulnerability disclosure policy file in the repository root alongside `CONTRIBUTING.md`.
* **Language-scope boundary:** Analyzes Go binaries and dependencies exclusively; Rust workspaces require distinct capability/unsafe auditing (`cargo-geiger`, `srx-verify`).
* **Why Sharbh uses it as Interop:** **`Capslock`** informs Sharbh's own pure-Rust capability-diffing design while serving strictly as an external Go **`Interop`** auditor for Go companion tools.

```mermaid
flowchart LR
    GoMod["Go Module + Transitive Deps"] --> SSA["analyzer/ + x/tools v0.52.0 Call Graph"]
    SSA --> Map["interesting/ Capability Rules (v0.3.4)"]
    Map --> Out["compare / graph / json / proto Output"]
    Out --> Gate["PR Capability-Expansion Gate"]
    Sharbh["Sharbh / srx-verify (Go Interop + Design Ref)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v0.3.4` (`2026-10-14`, `main` `ceef72d076` `2026-11-17`, `1,203` stars, `BSD-3-Clause`):** Updated `interesting/` capability classifications on Go `1.26.0`.
* **Steady minor progression:** Followed `v0.3.3`, `v0.3.2`, and `v0.3.1` with active commits pushed `2026-12-15`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`-packages`, `-granularity`, `-output`, `-capability`, `-noisy`, `-buildtags`, `-capability_map`) and custom protobuf/text capability maps.
* **Trust scope:** Performs static Go package loading and SSA analysis; does not execute target runtime binaries, though `go/packages` reads local module caches.
* **Keybindings:** None; non-interactive CLI tool.

---

## Developer Workflow Analysis

1. **Snapshot baseline capabilities:** Run `capslock -output=json > baseline.json` on trusted external Go dependencies.
2. **Diff dependency upgrades:** Run `capslock -output=compare baseline.json` to catch newly introduced `CAPABILITY_EXEC` or `CAPABILITY_NETWORK` paths.
3. **Trace exact call path:** Re-run with `-granularity=function -output=graph` to inspect why a benign update gained unexpected privileges.
4. **Apply concept to Rust:** Mirror static capability-delta gating inside `srx-verify` for pure-Rust dependency audits.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,203` stars, `55` forks, `16` open issues, and `5` open PRs on `google/capslock` (`BSD-3-Clause`).
* **Analysis latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Go CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `google/capslock`.
* **Ships root `SECURITY.md`:** Provides a clear Google OSS vulnerability reporting policy inside the repository root.
* **Reflection / cgo blind spots:** Static SSA call graphs cannot exhaustively resolve dynamic `reflect` calls, plugins, or arbitrary C code behind cgo.
* **False-positive noise:** Shared stdlib utilities pulling broad capabilities can trigger noisy diffs without `-noisy` tuning or custom `capability_map` overrides.

---

## Architectural Trade-offs and Limitations

* **Reachable call-graph analysis vs. manifest-only scanning:** Much stronger signal than CVE-only lockfile checks, yet requires full Go SSA construction (`go 1.26.0`).
* **Go-only ecosystem scope:** Directly audits Go tools (`sigstore-go`, `actionlint`, `umoci`), not Rust crates in Sharbh's workspace.
* **Conservative static soundness vs. runtime sandboxing:** Flags *potential* capabilities statically; runtime isolation (`srx-sandbox`) still enforces hard boundaries.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`BSD-3-Clause`**, `1,203` stars, `0` GHSAs. | Go-only; no Rust/JS/Python support. |
| Root `SECURITY.md`, `-output=compare`, tiny deps. | Dynamic `reflect`/cgo blind spots; SSA noise. |

| Opportunities | Threats |
| :--- | :--- |
| Blueprint for Rust capability-delta gates. | Static false positives cause alert fatigue. |
| Audits Go `Interop` tools before upgrade. | Requires tracking Go `1.26+` stdlib shifts. |

* **Strategic takeaway:** Keep **`Capslock`** as an external Go supply-chain **`Interop`** auditor and design reference for pure-Rust capability-diffing inside `srx-verify`.

---

## Competitive Positioning and TCO

| Dimension | Capslock (`v0.3.4`) | cargo-hack (`v0.6.48`) | poutine (`v1.1.x`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`BSD-3-Clause`** | **`Apache-2.0`** / **`MIT`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.26.0`) | Rust (`edition = "2024"`) | Go | Pure Rust |
| Primary role | Go capability analyzer | Feature/MSRV matrix tool | CI/CD supply-chain scan | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`BSD-3-Clause`** license; catches silent privilege creep during routine dependency bumps.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Blocks third-party Go library updates that suddenly gain network, exec, or `unsafe` capabilities.
* **SRE / operator:** Audits compiled Go supply-chain tools (`sigstore-go`, `umoci`) with reproducible `-output=json` diffs.
* **Developer:** Understands whether a transitive vulnerability actually lives on a reachable privileged call path.
* **Switching costs and lock-in:** Low — stateless CLI outputting standard JSON/protobuf; migration friction stays tiny, and churn triggers include false-positive noise or switching away from Go dependencies.

---

## STRIDE Threat Model

| Category | Risk in Capslock (`v0.3.4`) | Mitigation in Sharbh (`srx` / Audit Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Spoofed custom `capability_map` hides risky API | Review and commit capability maps in Git |
| **Tampering** | Altered baseline JSON masks new privileges | Sign/pin baseline files inside CI artifacts |
| **Repudiation** | Upgrade merged without capability diff | Record `-output=compare` logs in PR review |
| **Information Disclosure** | Static audit misses hidden exfiltration via cgo | Enforce runtime isolation via `srx-sandbox` |
| **Denial of Service** | Massive Go monorepo slows SSA analysis | Scope `-packages` to reachable main entrypoints |
| **Elevation of Privilege** | Dynamic `reflect`/plugin bypasses static check | Pair static audit with fail-closed OS sandbox |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Dynamic `reflect`/cgo hides capability | Medium | Medium | False sense of safety | `CAPABILITY_REFLECT` / `UNSAFE` flag | Enforce runtime sandbox boundaries |
| Go `1.26.0` toolchain mismatch | Low | Medium | Analyzer build fails | `go version` check | Run inside pinned Go container |
| Noisy transitive diff ignored | Low | High | Missed real escalation | PR policy gate | Tune `-capability` and baseline policy |
| Stdlib rename drifts `interesting/` | Low | Low | Unclassified API call | Release review | Track `v0.3.4+` upstream updates |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Go security teams, supply-chain engineers, and OpenSSF-aligned OSS maintainers. |
| **Positioning & Messaging** | Capability-based privilege-escalation detector for Go dependency updates. |
| **Distribution & Acquisition Channels** | Distributed via `google/capslock` (`1,203` stars), Go install, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`BSD-3-Clause`** OSS (`$0`); backed by Google OSS security engineers. |
| **Sales Motion & Adoption Loop** | Clear `-output=compare` PR comments convert teams auditing untrusted Go deps. |
| **Ecosystem, Partnerships & Moats** | Integrated with `deps.dev` / OpenSSF thinking and clean `golang.org/x/tools` SSA engine. |
| **Retention, Expansion & Risks** | Unique capability-diff niche; limited exclusively to the Go ecosystem. |

### Sharbh Counter-GTM Playbook

* **Rust-native concept transfer:** Bring static capability-delta gating to pure-Rust dependencies inside `srx-verify`.
* **Runtime defense remains king:** Treat static capability diffs as early warning signals, never substitutes for `srx-sandbox`.
* **Go audit helper:** Run `capslock` when reviewing external Go **`Interop`** upgrades (`sigstore-go`, `umoci`, `actionlint`).

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Capslock Effective Today

* Focused **`BSD-3-Clause`** Go capability analyzer (`1,203` stars, `55` forks, `v0.3.4`) on Go `1.26.0`, combining `golang.org/x/tools v0.52.0` SSA call graphs, `interesting/` rules, `-output=compare` diffs, root `SECURITY.md`, and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **External Go `Interop` + design reference:** Audits Go companion tools while inspiring pure-Rust capability-diffing in `srx-verify`.
* **Defense-in-depth enforcement:** Backs static capability checks with fail-closed OS/WASI runtime sandboxing (`srx-sandbox`).
* **Clean disclosure parity:** Shares root `SECURITY.md` hygiene discipline with Sharbh itself.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Treating static call-graph output as sufficient without runtime containment for `reflect`, plugins, or native code.
* Limiting capability-diff visibility to a single programming language ecosystem.
* Allowing unpinned mutable baseline JSON files to suppress privilege escalations.

---

## Primary Sources

* [google/capslock Repository (BSD-3-Clause)](https://github.com/google/capslock)
* [Capslock `v0.3.4` Tag](https://github.com/google/capslock/releases/tag/v0.3.4)
* [Capslock SECURITY.md](https://github.com/google/capslock/blob/main/SECURITY.md)

---

## Cross-References

* [sigstore-go Dossier](../sigstore-go/README.md)
* [umoci Dossier](../umoci/README.md)
* [actionlint Dossier](../actionlint/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
