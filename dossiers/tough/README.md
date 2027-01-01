# tough

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [awslabs/tough](https://github.com/awslabs/tough)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`) verified from root files and `tough/Cargo.toml` (GitHub API reports `null`)
* **Language / Stack:** **Rust** 5-crate workspace (`olpc-cjson`, `tough`, `tough-ssm`, `tough-kms`, `tuftool`, `resolver = "2"`, `edition = "2018"`) implementing The Update Framework (TUF) (`aws-lc-rs 1`, `rustls 0.23`, `reqwest 0.13`, `typed-path 0.9`, `snafu 0.8`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **tough** (`awslabs/tough`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `awslabs/tough` | SPDX `Apache-2.0` | release `tough-v0.24.1` | stars `240` | pushed `2026-12-08` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `tuftool` CLI (`tuftool-v0.17.1`) for creating, signing, delegating, and validating TUF repositories. |
| **TUI** | None | Non-interactive CLI and async Rust library crate (`tough`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `240` stars, `75` forks, `73` open issues, and `21` open PRs on `awslabs/tough` (`develop` branch, HEAD `a2728e8596` committed `2026-12-04`, `#964`, pushed `2026-12-08`).
* **Verified releases:** Latest **`tough-v0.24.1`** and **`tuftool-v0.17.1`** (`2026-12-08`), after `tough-v0.24.0` and `tuftool-v0.17.0` (`2026-07-10`).
* **Live Security Advisories (`11` published GHSAs, incl. `3` in 2026 and `5` in 2025, verified `2027-01-01`):** **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **5-crate Rust TUF workspace (`resolver = "2"`):** Splits canonical JSON (`olpc-cjson`), core client (`tough`), cloud KMS/SSM signers (`tough-kms`, `tough-ssm`), and CLI (`tuftool`).
* **Verified dual license (`LICENSE-APACHE`, `LICENSE-MIT`, `tough/Cargo.toml`):** GitHub API returns `null`, yet root license files and crate metadata confirm **`Apache-2.0`** and **`MIT`**.
* **Modern TLS/crypto stack:** Uses `aws-lc-rs 1`, `rustls 0.23`, `reqwest 0.13`, `rustls-platform-verifier 0.7`, `jiff 0.2`, `typed-path 0.9`, and `untrusted 0.7.1`.
* **AWS production pedigree:** Built by AWS Labs for Bottlerocket OS update metadata verification (`deny.toml`, `NOTICE`, `integ/failure-server`).
* **2026 advisory wave (`3` `[medium]`, `2026-04-24`):** `GHSA-v57p-gppj-p9vg` (multiple path traversal variants), `GHSA-4v58-8p28-2rq3` (missing delegated metadata validation), and `GHSA-8m7c-8m39-rv4x` (signature threshold bypass in delegated roles).
* **2025 rollback/delegation wave (`5`, `2025-03-27`):** `GHSA-q6r9-r9pw-4cf7` (delegated target rollback), `GHSA-76g3-38jv-wxh4` (timestamp cached after failed snapshot rollback check), `GHSA-j8x2-777p-23fc` (`[low]`, cyclic delegations), `GHSA-v4wr-j3w6-mxqc` (terminating delegations ignored), and `GHSA-5vmp-m5v2-hx47` (root sequential version skipped).
* **Historical advisories (`3`):** `GHSA-x3r5-q6mj-m485` (`[high]`, `2021`, target name sanitization), `GHSA-r56q-vv3c-6g9c` (`[low]`, `2021`, delegated role sanitization), and `GHSA-5q2r-92f9-4m49` (`[high]`, `2020`, threshold uniqueness).
* **Failure-injection integration suite (`integ/failure-server`):** Includes dedicated mock failure testing for TUF attack scenarios.
* **Legacy `edition = "2018"` core crate:** Contrasts with modern dependency bumps (`reqwest 0.13`, `jiff 0.2`, `aws-lc-rs 1`).
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` inside `awslabs/tough` despite 11 published GHSAs.
* **Why Sharbh uses it as Interop:** Sharbh designs clean-room pure-Rust update verification; **`tough`** serves strictly as an optional TUF **`Interop`** target and a vital `11`-GHSA spec-edge-case reference.

```mermaid
flowchart LR
    Repo["TUF Repo (root/timestamp/snapshot/targets)"] --> T["tough v0.24.1 + olpc-cjson"]
    T --> Del["Delegation Graph + Threshold Checks"]
    Del --> Path["typed-path 0.9 Sanitization"]
    Path --> Verify["Verified Signed Target Artifact"]
    Sharbh["Sharbh / srx-update (TUF Interop)"] --> T
```

---

## Release Notes and Feature Evolution

* **`tough-v0.24.1` / `tuftool-v0.17.1` (`2026-12-08`, `develop` `a2728e8596`, `240` stars, `Apache-2.0` / `MIT`):** Maintenance release (`#964`) following `tough-v0.24.0` / `tuftool-v0.17.0` (`2026-07-10`).
* **Security-driven 2025–2026 patches:** Closed `8` combined advisories across March 2025 (`5`) and April 2026 (`3`) targeting rollback, threshold, delegation, and path-traversal invariants.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `tuftool` CLI subcommands (`create`, `update`, `delegation`, `download`), `tough::RepositoryLoader` Rust builder API, and `tough-kms`/`tough-ssm` signer URIs.
* **Trust scope:** Validates signed software update metadata; always pin **`>= tough-v0.24.1`** and avoid caching metadata failing rollback checks (`GHSA-76g3-38jv-wxh4`).
* **Keybindings:** Non-interactive CLI and library crates only.

---

## Developer Workflow Analysis

1. **Pin `tough >= 0.24.1` / `tuftool >= 0.17.1`:** Confirm every 2025–2026 rollback, delegation, and path-traversal patch stays active.
2. **Adopt `11` GHSAs as TUF conformance tests:** Verify cyclic delegations, terminating roles, sequential root versions, unique key thresholds, and cache-after-fail rejection.
3. **Avoid unverified cloud KMS bloat:** Exclude `tough-kms` and `tough-ssm` when running local/offline TUF verification.
4. **Watch `aws-lc-rs` / `untrusted 0.7.1` pin:** Track noted `aws-lc-rs#468` version locking inside `Cargo.toml`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `240` stars, `75` forks, `73` open issues, and `21` open PRs on `awslabs/tough` (`Apache-2.0` and `MIT`).
* **Advisory history:** `11` published GHSAs (`2` high, `7` medium, `2` low across `2020`–`2026`).
* **Metadata verify latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **2026 GHSAs (`3` `[medium]`, `2026-04-24`):** `GHSA-v57p-gppj-p9vg` (path traversal variants), `GHSA-4v58-8p28-2rq3` (missing delegated metadata validation), and `GHSA-8m7c-8m39-rv4x` (delegated role threshold bypass).
* **2025 GHSAs (`5`, `2025-03-27`):** `GHSA-q6r9-r9pw-4cf7` (delegated rollback), `GHSA-76g3-38jv-wxh4` (caching failed timestamp), `GHSA-j8x2-777p-23fc` (cyclic delegation), `GHSA-v4wr-j3w6-mxqc` (terminating role ignored), and `GHSA-5vmp-m5v2-hx47` (root sequential check).
* **2020–2021 GHSAs (`3`):** `GHSA-x3r5-q6mj-m485` (`[high]`), `GHSA-r56q-vv3c-6g9c` (`[low]`), and `GHSA-5q2r-92f9-4m49` (`[high]`).
* **Missing root `SECURITY.md`:** Surprising gap given AWS Labs stewardship and 11 published advisories.

---

## Architectural Trade-offs and Limitations

* **Complete TUF delegation engine vs. spec complexity:** Full TUF delegations, rollbacks, and thresholds triggered repeated logic bugs (`8` GHSAs in 2025–2026).
* **Legacy `edition = "2018"` & `olpc-cjson`:** Custom canonical JSON and older crate conventions increase maintenance effort.
* **AWS-centric signer crates:** `tough-kms` and `tough-ssm` add cloud coupling irrelevant to local-first ADE verification.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**/`MIT` (verified), AWS pedigree. | `11` GHSAs (`8` in 2025–2026); no root `SECURITY.md`. |
| `integ/failure-server`, `rustls 0.23`, `deny.toml`. | `null` GitHub license API; `edition = "2018"`. |

| Opportunities | Threats |
| :--- | :--- |
| 11-GHSA blueprint strengthens Sharbh updaters. | Subtle delegation/rollback bugs in custom TUF. |
| Optional external `tuftool` repository helper. | `aws-lc-rs` / `untrusted` dependency pins. |

* **Strategic takeaway:** Keep **`tough`** strictly as optional TUF **`Interop`**; reuse its 11 historical advisories to harden Sharbh's own update-verification test suite.

---

## Competitive Positioning and TCO

| Dimension | tough (`v0.24.1`) | oras-go (`v3.1.0`) | gittuf (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (5 crates) | Go (`1.26.0`) | Go (`1.27.3`) | Pure Rust |
| Primary role | TUF repo client & CLI | OCI artifact Go SDK | Git TUF policy layer | Local-first ADE |
| Published GHSAs | `11` (`3` in 2026) | `16` (all 2026) | `5` (all 2026) | N/A |

* **Operational TCO:** `$0` dual-permissive license; TUF spec complexity demands disciplined version tracking across releases.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Signs and serves immutable OS or package update metadata with `tuftool` and TUF delegations.
* **Security engineer:** Audits rollback, threshold, cycle-detection, and path-sanitization invariants across `11` real GHSAs.
* **SRE / operator:** Tracks `tough-v0.24.1+` upgrades across Bottlerocket-style update pipelines.
* **Developer:** Integrates verified artifact downloads via `rustls 0.23` and `typed-path 0.9`.
* **Switching costs and lock-in:** Moderate — TUF metadata format is open across implementations (`go-tuf`, `python-tuf`), yet `tough-kms`/`tough-ssm` signer configs tie cloud ops to AWS; churn triggers include recurring delegation bugs or missing `SECURITY.md`.

---

## STRIDE Threat Model

| Category | Risk in tough (`v0.24.1`) | Mitigation in Sharbh (`srx` / Updater) |
| :--- | :--- | :--- |
| **Spoofing** | Threshold bypass (`GHSA-8m7c-8m39-rv4x`, `GHSA-5q2r-92f9-4m49`) | Deduplicate signer key IDs before counting |
| **Tampering** | Path traversal (`GHSA-v57p-gppj-p9vg`, `GHSA-x3r5-q6mj-m485`) | Enforce strict `typed-path` confinement |
| **Repudiation** | Missing sequential root check (`GHSA-5vmp-m5v2-hx47`) | Enforce strict monotonic `+1` root versions |
| **Information Disclosure** | Failed timestamp cached (`GHSA-76g3-38jv-wxh4`) | Commit metadata cache strictly post-verify |
| **Denial of Service** | Cyclic delegation loop (`GHSA-j8x2-777p-23fc`) | Track visited roles and cap graph depth |
| **Elevation of Privilege** | Terminating delegation ignored (`GHSA-v4wr-j3w6-mxqc`) | Halt delegation traversal on terminating bit |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Delegated rollback / threshold bypass | Critical | Medium | Malicious update accepted | Conformance tests | Pin **`>= tough-v0.24.1`** |
| Failed timestamp pollutes local cache | High | Low | Freeze / rollback DoS | Cache rollback test | Purge cache; verify before persist |
| Target path traversal writes outside root | Critical | Low | Host file overwrite | Path fuzzing | Reject `..`/absolute target names |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Track AWS Labs / RustSec advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | AWS Bottlerocket teams, Rust OS/package updaters, and TUF-compliant artifact platforms. |
| **Positioning & Messaging** | Pure-Rust TUF client and `tuftool` repository manager backed by AWS Labs. |
| **Distribution & Acquisition Channels** | Distributed via `awslabs/tough` (`240` stars, `75` forks) and crates.io (`tough 0.24.1`, `tuftool 0.17.1`). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); maintained by AWS Labs. |
| **Sales Motion & Adoption Loop** | Powers Bottlerocket OS updates directly, driving real-world TUF hardening. |
| **Ecosystem, Partnerships & Moats** | Tight AWS KMS/SSM integration plus `olpc-cjson` and `integ/failure-server`. |
| **Retention, Expansion & Risks** | Steady enterprise backing; repeated delegation/rollback GHSAs illustrate TUF's innate subtlety. |

### Sharbh Counter-GTM Playbook

* **11-GHSA updater test harness:** Reuse every historical `tough` advisory (unique thresholds, cycles, terminating roles, cache-after-verify, path traversal) inside Sharbh's `srx-sandbox` updater tests.
* **Lean local verification:** Avoid importing `tough-kms` or `tough-ssm` cloud dependencies.
* **Verify root license files:** Document dual **`Apache-2.0`** / **`MIT`** clearly despite GitHub's `null` SPDX response.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes tough Effective Today

* Production AWS Labs dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust TUF implementation (`240` stars, `tough-v0.24.1`, `tuftool-v0.17.1`) with `rustls 0.23`, `typed-path 0.9`, `deny.toml`, and `integ/failure-server`.

### 2. How Sharbh Outperforms or Uses It

* **Optional TUF `Interop` + spec checklist:** Verifies external TUF repositories and feeds 11 concrete conformance tests into Sharbh's own pure-Rust update verifier.
* **Simpler signed-release core:** Avoids complex multi-level delegation graphs unless explicitly required.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Caching unverified timestamp metadata before snapshot rollback checks complete (`GHSA-76g3-38jv-wxh4`).
* Duplicate-key threshold counting, cyclic delegation hangs, and missing `SECURITY.md`.
* GitHub API `null` SPDX status requiring manual `Cargo.toml` and root license verification.

---

## Primary Sources

* [awslabs/tough Repository (Apache-2.0 / MIT)](https://github.com/awslabs/tough)
* [tough `v0.24.1` Release Notes](https://github.com/awslabs/tough/releases/tag/tough-v0.24.1)
* [tough Security Advisories (`11` GHSAs)](https://github.com/awslabs/tough/security/advisories)

---

## Cross-References

* [oras-go Dossier](../oras-go/README.md)
* [go-tuf Dossier](../go-tuf/README.md)
* [gittuf Dossier](../gittuf/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)