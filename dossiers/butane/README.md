# butane

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [coreos/butane](https://github.com/coreos/butane) ([Butane Docs](https://coreos.github.io/butane/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`) — **archived `2026-12-04`** (merged into `coreos/ignition` `butane/` subdirectory)
* **Language / Stack:** **Go** (`1.24.0`, `toolchain go1.24.5`) YAML-to-Ignition transpiler (`coreos/ignition/v2 v2.26.0`, `coreos/go-systemd/v22 v22.7.0`, `coreos/vcontext`, `spf13/pflag v1.1.0`, `gopkg.in/yaml.v3 v3.0.1`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **butane** (`coreos/butane`, redirect alias `coreos/fcct`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `coreos/butane` | SPDX `Apache-2.0` | release `v0.29.0` | stars `331` | pushed `2026-12-04` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `butane` transpiler converting human-readable YAML configs into strict Ignition JSON. |
| **TUI** | None | Non-interactive validator and stdout/file emitter only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`coreos.github.io/butane/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `331` stars, `88` forks, `0` open issues, and `0` open PRs on `coreos/butane` (`main` branch, HEAD `c267606378` committed and pushed `2026-12-04`, **`archived: true`**; redirect alias `coreos/fcct`).
* **Verified releases:** Latest **`v0.29.0`** (`2026-07-07`, rolled back OpenShift 4.22.0 to Ignition 3.5.0), after `v0.28.0` (`2026-05-21`, Fedora 44 key), `v0.27.0` (`2026-03-05`, FCOS 1.7.0/1.8.0-exp), and `v0.26.0` (`2026-01-21`, Fedora 43 key).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Formal archive milestone (`2026-12-04`, `archived: true`):** Merged directly into the `butane/` subdirectory of `coreos/ignition`; Ignition `2.27.0+` accepts Butane YAML natively at boot per `coreos/fedora-coreos-tracker#2006`.
* **Why Sharbh disqualifies it:** Sharbh disqualifies archived upstream repositories under `AGENTS.md` Section 2; new work must target active `coreos/ignition` instead of frozen `coreos/butane`.
* **Historical rename lineage (`coreos/fcct` -> `coreos/butane`):** Originally shipped as Fedora CoreOS Config Transpiler (`fcct`) before consolidating under `coreos/butane` and now `coreos/ignition`.
* **Schema-versioned transpilation (`coreos/ignition/v2 v2.26.0`):** Translates ergonomic Butane YAML specs (FCOS, OpenShift, Flatcar variants) into strict, machine-oriented Ignition JSON.
* **Source-mapped validation (`coreos/vcontext`):** Reports precise YAML line/column validation errors across nested structs and Ignition schemas.
* **Systemd unit validation (`coreos/go-systemd/v22 v22.7.0`):** Checks embedded `systemd` unit files before generating final boot configs.
* **Go toolchain footprint (`go 1.24.0`, `toolchain go1.24.5`):** Small CLI pulling `spf13/pflag v1.1.0` and `gopkg.in/yaml.v3 v3.0.1`.
* **Release key rotation cadence:** Releases `v0.26.0` (`2026-01-21`) and `v0.28.0` (`2026-05-21`) primarily rotated Fedora 43 and Fedora 44 signing keys.
* **OpenShift spec rollback (`v0.29.0`, `2026-07-07`):** Reverted OpenShift 4.22.0 targeting back to Ignition `3.5.0`, showing tight coupling to distro release matrices.
* **Agent-era repo files and packaging:** Contains `AGENTS.md`, `CLAUDE.md`, `.gemini/`, `.opencode/`, `Dockerfile`, and `signing-ticket.sh` in its final frozen tree.
* **Design lesson for Sharbh:** Collapsing a standalone transpiler (`butane`) into its consumer (`ignition 2.27.0+`) removes redundant CLI hops, version skew, and YAML-to-JSON conversion steps.

```mermaid
flowchart LR
    YAML["Butane YAML Spec (FCOS / OpenShift)"] --> Old["coreos/butane v0.29.0 (Archived 2026-12-04)"]
    Old --> IgnJSON["Ignition JSON (v2.26.0)"]
    YAML --> New["coreos/ignition 2.27.0+ (butane/ Subdir)"]
    New --> Boot["Native Boot Provisioning"]
    Sharbh["Sharbh Policy Gate"] --> Block["Disqualified: Archived Repository"]
```

---

## Release Notes and Feature Evolution

* **`v0.29.0` (`2026-07-07`, `main` `c267606378` `2026-12-04`, `archived: true`):** Rolled back OpenShift 4.22.0 to Ignition `3.5.0`; final standalone release before the `2026-12-04` merge into `coreos/ignition`.
* **2026 key/spec updates:** Followed `v0.28.0` (`2026-05-21`, Fedora 44 key), `v0.27.0` (`2026-03-05`, FCOS 1.7.0/1.8.0-exp), and `v0.26.0` (`2026-01-21`, Fedora 43 key).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Butane YAML input specs with `variant` and `version` fields, plus CLI `--files-dir`, `--strict`, and `--pretty` flags.
* **Trust scope:** Excluded from Sharbh active dependencies (`Disqualified`, archived `2026-12-04`); read-only reference only for schema migration notes.
* **Keybindings:** Non-interactive CLI transpiler only.

---

## Developer Workflow Analysis

1. **Migrate to `coreos/ignition` `2.27.0+`:** Drop standalone `butane` build steps where boot images already accept native Butane YAML.
2. **Watch archived repo dependencies:** Flag frozen `coreos/butane` container pins in CI so signing keys never silently expire.
3. **Prefer single-format configs:** Borrow Ignition's consolidation lesson inside Sharbh — keep YAML as canonical config without forcing separate standalone transpilers.
4. **Audit redirect chains:** Track both `coreos/fcct` and `coreos/butane` aliases so stale docs do not mislead operators.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `331` stars, `88` forks, `0` open issues, and `0` open PRs on archived `coreos/butane` (`Apache-2.0`, alias `coreos/fcct`).
* **Transpile latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.
* **Archive date:** `2026-12-04` (merged into `coreos/ignition` `butane/` subdirectory).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; repository is frozen read-only (`archived: true`), so future fixes land exclusively in `coreos/ignition`.
* **Missing root `SECURITY.md`:** No root `SECURITY.md` disclosure file in the archived tree.
* **Stale dependency risk:** Frozen `go 1.24.0` (`toolchain go1.24.5`), `coreos/ignition/v2 v2.26.0`, and `gopkg.in/yaml.v3 v3.0.1` will receive zero standalone security updates.
* **Version-matrix churn:** Historically required frequent point releases strictly to track Fedora signing keys (`v0.26.0`, `v0.28.0`) and OpenShift Ignition targets (`v0.29.0`).

---

## Architectural Trade-offs and Limitations

* **Human-friendly YAML transpiler vs. extra pipeline stage:** Maintaining a separate CLI created permanent version skew against `coreos/ignition`, which forced the `2026-12-04` merge.
* **Go static binary portability vs. archived status:** Easy single-binary distribution no longer compensates for an archived codebase.
* **Tight distro key embedding:** Hardcoding Fedora release keys into CLI releases slowed upgrades and triggered unnecessary patch tags.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, `0` active GHSAs, clean `vcontext`. | **Archived `2026-12-04`** (`archived: true`). |
| Adopted natively by `coreos/ignition 2.27.0+`. | Frozen Go deps; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Direct boot-time YAML simplifies CoreOS ops. | Stale CI pins miss future key/CVE updates. |
| Validates Sharbh single-format YAML rule. | Multi-hop rename confusion (`fcct` -> `butane`). |

* **Strategic takeaway:** Mark **`butane`** **`Disqualified`** (archived `2026-12-04`); track `coreos/ignition` `2.27.0+` instead when referencing immutable Linux host provisioning.

---

## Competitive Positioning and TCO

| Dimension | butane (`v0.29.0`) | bootc (`v1.17.7`) | composefs (`v1.0.8`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** (archived) | **`Apache-2.0`** and **`MIT`** | `LGPL-2.1-or-later` / `GPL-2.0` | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Interop`** | **`Disqualified`** | Core platform |
| Implementation lang | Go (`1.24.0`) | Rust (13 crates) | C (`libcomposefs`) | Pure Rust |
| Primary role | Ignition YAML transpiler | Bootable OCI host manager | Read-only overlay+EROFS fs | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `profile.thin` `5.8mb` bin | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** Maintaining frozen standalone `butane` CI containers adds silent CVE and expired-key risk; consolidating onto `coreos/ignition 2.27.0+` eliminates one build tool completely.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **CoreOS / OpenShift engineer:** Writes readable declarative YAML for immutable host first-boot provisioning instead of hand-editing Ignition JSON.
* **Platform maintainer:** Eliminates separate transpilation jobs by upgrading hosts to `coreos/ignition 2.27.0+`.
* **Security reviewer:** Retires archived repositories and stale container tags from production CI pipelines.
* **Switching costs and lock-in:** Low — Butane YAML schemas moved directly into `coreos/ignition` `butane/`; migration friction is minor (remove standalone CLI step and update image pin), and churn triggers include the `2026-12-04` archive and frozen Go dependencies.

---

## STRIDE Threat Model

| Category | Risk in butane (`v0.29.0`) | Mitigation in Sharbh (`srx` Policy Gate) |
| :--- | :--- | :--- |
| **Spoofing** | Expired/stale embedded Fedora signing key | Disqualify archived binary; use `ignition 2.27+` |
| **Tampering** | Unpatched `yaml.v3` or `ignition/v2` flaw | Reject archived `coreos/butane` in CI |
| **Repudiation** | Stale `fcct`/`butane` alias breaks audit trail | Record redirect lineage in `sources.md` |
| **Information Disclosure** | `--files-dir` accidentally embeds local secrets | Keep provisioning specs secret-free |
| **Denial of Service** | Malformed YAML crashes unmaintained Go parser | Retire standalone binary; upgrade upstream |
| **Elevation of Privilege** | Misconfigured systemd unit grants root shell | Validate specs strictly via `ignition` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Frozen repo misses Go/YAML CVE | High | Medium | Vulnerable CI build image | `archived: true` check | Migrate to `coreos/ignition 2.27.0+` |
| Stale embedded Fedora key | Medium | High | Verification failure on new ISOs | Release check | Upgrade to active `ignition` release |
| Broken external doc links | Low | Medium | Operator follows `coreos/fcct` | Alias check | Update links to `coreos/ignition` |
| Missing root `SECURITY.md` | Low | Low | Slower advisory routing | Repo hygiene check | Track `coreos/ignition` security tab |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Fedora CoreOS, Flatcar, and OpenShift immutable-infrastructure operators. |
| **Positioning & Messaging** | Readable YAML front-end for strict Ignition boot-time provisioning (now retired into `ignition`). |
| **Distribution & Acquisition Channels** | Archived GitHub repo `coreos/butane` (`331` stars, alias `coreos/fcct`); successor lives inside `coreos/ignition`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); backed historically by Red Hat CoreOS engineering. |
| **Sales Motion & Adoption Loop** | Adopted naturally with Fedora CoreOS docs, then folded into `ignition 2.27.0+` to remove friction. |
| **Ecosystem, Partnerships & Moats** | Deep OpenShift, FCOS, and `go-systemd` integration (`coreos/fedora-coreos-tracker#2006`). |
| **Retention, Expansion & Risks** | Standalone lifecycle ended `2026-12-04`; active development continues exclusively in `coreos/ignition`. |

### Sharbh Counter-GTM Playbook

* **Collapse extra transpilers:** Follow `ignition`'s lead — let Sharbh ingest canonical YAML directly without shipping redundant standalone converters.
* **Automate archive detection:** Keep `archived: true` repositories strictly **`Disqualified`** so Sharbh never inherits unmaintained dependencies.
* **Track repo lineages:** Preserve `coreos/fcct` -> `coreos/butane` in `dossiers/sources.md` for complete ecosystem traceability.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes butane Effective Today

* Historically effective **`Apache-2.0`** Go transpiler (`331` stars, `v0.29.0`) with source-mapped `vcontext` diagnostics and `go-systemd` unit checks; successfully graduated directly into `coreos/ignition` `2.27.0+` on `2026-12-04`.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified` (archived):** Sharbh blocks archived repositories under `AGENTS.md` Section 2 and points operators to active `coreos/ignition`.
* **Architectural lesson:** Validates Sharbh's native YAML-first manifest approach without requiring extra transpilation binaries.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Shipping a separate standalone YAML-to-JSON transpiler that permanently lags its target consumer.
* Relying on archived repositories with frozen `go 1.24.0` / `yaml.v3` dependency graphs and embedded distro keys.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [coreos/butane Archived Repository (Apache-2.0)](https://github.com/coreos/butane)
* [Butane `v0.29.0` Release Notes](https://github.com/coreos/butane/releases/tag/v0.29.0)
* [Fedora CoreOS Tracker #2006 (Ignition 2.27.0+ Native Butane)](https://github.com/coreos/fedora-coreos-tracker/issues/2006)

---

## Cross-References

* [bootc Dossier](../bootc/README.md)
* [composefs Dossier](../composefs/README.md)
* [cargo-component Dossier](../cargo-component/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)