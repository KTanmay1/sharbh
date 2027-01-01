# gittuf

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [gittuf/gittuf](https://github.com/gittuf/gittuf) ([gittuf.dev](https://gittuf.dev))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Go** (`1.27.3`) cryptographic Git security policy layer (`go-git/v6 v6.0.0-beta.2`, `sigstore/cosign/v3 v3.1.6`, `sigstore-go v1.4.1`, `gitsign v0.18.0`, `in-toto/attestation v1.2.0`, `hiddeco/sshsig v0.6.0`, `bubbletea v1.3.11`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **gittuf** (`gittuf/gittuf`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `gittuf/gittuf` | SPDX `Apache-2.0` | release `v0.19.0` | stars `715` | pushed `2026-12-30` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `gittuf` CLI (`cobra v1.10.2`) for root-of-trust, rule policy, reference attestation, and `verify-ref`. |
| **TUI** | Partial | Pulls `charmbracelet/bubbletea v1.3.11`, `bubbles v1.0.1`, and `lipgloss v1.1.1` for interactive views. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Project site hosted at `gittuf.dev` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `715` stars, `213` forks, `197` open issues, and `86` open PRs on `gittuf/gittuf` (`main` branch, HEAD `ea34396124` committed `2026-12-28`, pushed `2026-12-30`).
* **Verified releases:** Latest **`v0.19.0`** (`2026-12-21`), after `v0.18.0` (`2026-11-12`), `v0.17.0` (`2026-10-19`), and `v0.16.0` (`2026-09-04`).
* **Live Security Advisories (`5` published 2026 GHSAs, verified `2027-01-01`):** **Ships root `SECURITY.md` AND `SECURITY_INSIGHTS.yml`**.

---

## Core Concepts and Technical Mechanisms

* **Independent Git trust layer (TUF + in-toto):** Stores signed policy metadata inside dedicated Git refs (`refs/gittuf/*`) so repository integrity no longer depends solely on forge UI settings.
* **Multi-format signing integration:** Supports SSH (`hiddeco/sshsig v0.6.0`), GPG (`ProtonMail/go-crypto v1.5.2`), and keyless Sigstore (`cosign/v3 v3.1.6`, `sigstore-go v1.4.1`, `gitsign v0.18.0`, `fulcio v1.10.2`).
* **Reference-state logs (`in-toto/attestation v1.2.0`):** Records verifiable reference history to detect unauthorized force-pushes and replayed Git refs.
* **Strong OpenSSF security metadata:** **Ships root `SECURITY.md`, `SECURITY_INSIGHTS.yml`, `CITATION.bib`, and `MAINTAINERS.txt`**.
* **Special-character filename policy bypass (`GHSA-hxqr-h35w-2898` `[medium]`, `2026-11-12`):** Improper policy application allowed rules to miss filenames carrying special characters.
* **Propagated controller policy omission (`GHSA-pchw-g6rm-gxvh` `[medium]`, `2026-11-12`):** Propagated controller policies were not loaded during verification checks.
* **Invalid policy trust gap (`GHSA-774m-m728-236h` `[low]`, `2026-10-19`):** Bypassing the apply-policy workflow allowed invalid policies to be trusted during verification.
* **Global-rule bypass (`GHSA-qc8j-pcph-6q9x` `[medium]`, `2026-09-04`):** Presence of global rules let specific policy rules be bypassed unexpectedly.
* **Policy rollback flaw (`GHSA-vxvc-cg7j-rwqj` `[medium]`, `2026-05-01`):** Policy metadata could be rolled back to an earlier valid version without triggering rejection.
* **Heavy bleeding-edge Go graph (`go 1.27.3`, `go-git/v6 v6.0.0-beta.2`):** Combines beta `go-git/v6`, Sigstore, Azure/GCP KMS SDKs, and TUI libraries inside one Go binary.
* **Why Sharbh uses it as Interop:** Sharbh enforces SSH-signed commits and pure-Rust Cedar policies internally; **`gittuf`** serves strictly as an optional external Go Git-policy **`Interop`** verifier.

```mermaid
flowchart LR
    Repo["Git Repo + refs/gittuf/*"] --> Pol["TUF Root + Rule Policy + RSL"]
    Sig["sshsig / GPG / Sigstore / in-toto"] --> Pol
    Pol --> Ver["gittuf verify-ref (v0.19.0)"]
    Ver --> Check["Reject Bypass / Rollback (GHSA Fixes)"]
    Sharbh["Sharbh / srx-git (Policy Interop)"] --> Ver
```

---

## Release Notes and Feature Evolution

* **`v0.19.0` (`2026-12-21`, `main` `ea34396124`, pushed `2026-12-30`, `715` stars, `Apache-2.0`):** Latest release continuing rapid monthly hardening across `refs/gittuf/*` policy evaluation.
* **2026 advisory-driven releases:** `v0.18.0` (`2026-11-12`) fixed `GHSA-hxqr-h35w-2898` and `GHSA-pchw-g6rm-gxvh`; `v0.17.0` (`2026-10-19`) fixed `GHSA-774m-m728-236h`; `v0.16.0` (`2026-09-04`) fixed `GHSA-qc8j-pcph-6q9x`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `refs/gittuf/root`, `refs/gittuf/policy`, `refs/gittuf/reference-state-log`, `gittuf.dev` CLI flags, and `SECURITY_INSIGHTS.yml`.
* **Trust scope:** Validates Git history cryptographically across untrusted mirrors; pin **`>= v0.19.0`** so all five 2026 policy-bypass and rollback fixes stay active.
* **Keybindings:** Optional `bubbletea` TUI prompts inside interactive subcommands only.

---

## Developer Workflow Analysis

1. **Pin patched verifier releases:** Require **`>= v0.19.0`** in CI so rollback (`GHSA-vxvc-cg7j-rwqj`) and global-rule bypass (`GHSA-qc8j-pcph-6q9x`) remain closed.
2. **Test special-character paths:** Verify policy globs explicitly against unusual filenames (`GHSA-hxqr-h35w-2898` lesson).
3. **Keep Sharbh policy pure Rust:** Enforce workspace rules using Sharbh's own Cedar policy engine rather than embedding Go `gittuf` or `go-git/v6-beta`.
4. **Emit `SECURITY_INSIGHTS.yml`:** Borrow `gittuf`'s OpenSSF machine-readable security manifest for external audits.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `715` stars, `213` forks, `197` open issues, and `86` open PRs on `gittuf/gittuf` (`Apache-2.0`).
* **2026 advisory density:** `5` published GHSAs during 2026 (`4` medium, `1` low).
* **Verification latency & Idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-hxqr-h35w-2898` `[medium]` (`2026-11-12`):** Special characters in filenames evaded policy matching during verification.
* **`GHSA-pchw-g6rm-gxvh` `[medium]` (`2026-11-12`):** Propagated controller policies were omitted during verification passes.
* **`GHSA-774m-m728-236h` `[low]` (`2026-10-19`):** Bypassing the apply-policy workflow allowed invalid policies to be trusted.
* **`GHSA-qc8j-pcph-6q9x` `[medium]` (`2026-09-04`):** Global rules inadvertently allowed specific policy rules to be bypassed.
* **`GHSA-vxvc-cg7j-rwqj` `[medium]` (`2026-05-01`):** Policy could be rolled back to an earlier valid version.
* **Disclosure hygiene:** **Ships root `SECURITY.md` AND `SECURITY_INSIGHTS.yml`**; heavy `v0.x` policy churn demands fast upgrades.

---

## Architectural Trade-offs and Limitations

* **Forge-independent cryptographic Git trust vs. policy-engine complexity:** Removing trust in GitHub/GitLab branch rules requires complex rule composition where 5 bypass/rollback bugs emerged in 2026.
* **All-in-one Go stack vs. lean verifier:** Bundling `go-git/v6-beta`, `cosign/v3`, `gitsign`, KMS SDKs, and `bubbletea` swells binary and maintenance size.
* **Pre-1.0 velocity (`v0.19.0`):** Fast monthly releases (`197` issues, `86` PRs) require disciplined version pinning.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, OpenSSF design, `SECURITY_INSIGHTS.yml`. | `5` policy-bypass/rollback GHSAs in 2026. |
| Root `SECURITY.md`, SSH/GPG/Sigstore support. | Heavy Go dep graph incl. `go-git/v6-beta`. |

| Opportunities | Threats |
| :--- | :--- |
| Forge-independent repo integrity for mirrors. | Subtle rule-precedence bugs in complex policies. |
| Five 2026 GHSAs guide Sharbh Cedar policy tests. | Operator friction adopting `refs/gittuf/*` workflows. |

* **Strategic takeaway:** Keep **`gittuf`** strictly as an optional external Git-policy **`Interop`** verifier; apply its 2026 policy-bypass lessons directly inside Sharbh's pure-Rust Cedar rules.

---

## Competitive Positioning and TCO

| Dimension | gittuf (`v0.19.0`) | crun (`1.32`) | cargo-geiger (`0.14.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`GPL-2.0-or-later`** / `LGPL-2.1+` | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Disqualified`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.27.3`) | C (`libcrun`) | Rust (3 crates) | Pure Rust |
| Primary role | Git policy/RSL verifier | Fast OCI container runtime | Unsafe Rust detector | Local-first ADE |
| 2026 GHSAs | `5` (4 med, 1 low) | `8` (3 high, 2 med, 3 low) | `0` | N/A |

* **Operational TCO:** `$0` **`Apache-2.0`** license; raises assurance on multi-mirror Git repos when pinned cleanly (`>= v0.19.0`).

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Replaces forge-only branch protections with signed, portable policies inside `refs/gittuf/*`.
* **Security engineer:** Audits reference-state logs to catch unauthorized force-pushes or replayed commits.
* **SRE / operator:** Tracks OpenSSF `SECURITY_INSIGHTS.yml` compliance across critical upstream repositories.
* **Switching costs and lock-in:** Moderate — Git objects stay untouched, yet rolling out signed `refs/gittuf/*` keys and contributor tooling adds workflow friction; churn triggers include `v0.x` policy-bypass bugs or complex controller-rule debugging.

---

## STRIDE Threat Model

| Category | Risk in gittuf (`v0.19.0`) | Mitigation in Sharbh (`srx` / Git Interop) |
| :--- | :--- | :--- |
| **Spoofing** | Replayed policy rollback (`GHSA-vxvc-cg7j-rwqj`) | Pin **`>= v0.19.0`** and monotonic version checks |
| **Tampering** | Special-char filename bypass (`GHSA-hxqr-h35w-2898`) | Test Cedar path matchers on metacharacters |
| **Repudiation** | Unapplied policy accepted (`GHSA-774m-m728-236h`) | Reject invalid/uncommitted policy states |
| **Information Disclosure** | Public refs reveal maintainer key hierarchies | Use dedicated signing keys per repo |
| **Denial of Service** | Global-rule conflict blocks valid merges | Audit policy diffs with unit tests |
| **Elevation of Privilege** | Global rule shadows narrow block (`GHSA-qc8j-pcph-6q9x`) | Fail-closed Cedar `forbid` precedence |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Policy rolled back to older valid version | High | Low | Weakened repo protection | RSL / version check | Upgrade to **`>= v0.19.0`** |
| Global rule shadows path restriction | High | Medium | Unreviewed commit merged | Policy test suite | Upgrade past `v0.16.0` (`v0.19.0+`) |
| Special-char filename skips rule | Medium | Medium | Unchecked sensitive file | Fuzz/unit tests | Upgrade past `v0.18.0` (`v0.19.0+`) |
| `go-git/v6-beta` regression | Low | Medium | Broken ref verification | CI error | Pin exact `gittuf` release tag |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | OpenSSF / CNCF maintainers, security-critical Git repos, and regulated enterprises. |
| **Positioning & Messaging** | Independent cryptographic security layer enforcing TUF-style policies directly inside Git. |
| **Distribution & Acquisition Channels** | Distributed via `gittuf/gittuf` (`715` stars, `213` forks), `gittuf.dev`, and `goreleaser` binaries. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); OpenSSF sandbox project. |
| **Sales Motion & Adoption Loop** | Driven by supply-chain compliance teams seeking forge-independent commit verification. |
| **Ecosystem, Partnerships & Moats** | Deep Sigstore, `in-toto`, `gitsign`, and academic backing (`CITATION.bib`). |
| **Retention, Expansion & Risks** | Strong community interest (`86` open PRs); pre-1.0 policy-bypass bugs require rapid upgrades. |

### Sharbh Counter-GTM Playbook

* **Five-GHSA Cedar test suite:** Test Sharbh's pure-Rust Cedar rules against rollback, special-character filenames, missing propagated policies, invalid policy states, and global-rule shadowing.
* **Keep `gittuf` optional:** Invoke external `gittuf >= v0.19.0` only when a repo explicitly opts into `refs/gittuf/*`.
* **Adopt `SECURITY_INSIGHTS.yml`:** Surface machine-readable OpenSSF security posture alongside `SECURITY.md`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes gittuf Effective Today

* Pioneering **`Apache-2.0`** OpenSSF Git policy layer (`715` stars, `v0.19.0`) combining TUF, `in-toto`, `sshsig`, Sigstore, root **`SECURITY.md`**, and **`SECURITY_INSIGHTS.yml`**.

### 2. How Sharbh Outperforms or Uses It

* **Optional Git-policy `Interop`:** Verifies external `refs/gittuf/*` repositories without dragging `go-git/v6-beta` or KMS SDKs into Sharbh.
* **Simpler fail-closed policy core:** Sharbh's pure-Rust Cedar engine enforces monotonic, `forbid`-wins policy precedence without multi-layer rule shadowing.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Allowing global rules or special-character filenames to bypass specific restrictions (`GHSA-qc8j-pcph-6q9x`, `GHSA-hxqr-h35w-2898`).
* Accepting rolled-back or unapplied policy states (`GHSA-vxvc-cg7j-rwqj`, `GHSA-774m-m728-236h`).
* Embedding heavy beta Go dependency graphs in local developer binaries.

---

## Primary Sources

* [gittuf/gittuf Repository (Apache-2.0)](https://github.com/gittuf/gittuf)
* [gittuf Official Site](https://gittuf.dev)
* [GHSA-vxvc-cg7j-rwqj Advisory](https://github.com/gittuf/gittuf/security/advisories/GHSA-vxvc-cg7j-rwqj)
* [GHSA-hxqr-h35w-2898 Advisory](https://github.com/gittuf/gittuf/security/advisories/GHSA-hxqr-h35w-2898)
* [GHSA-qc8j-pcph-6q9x Advisory](https://github.com/gittuf/gittuf/security/advisories/GHSA-qc8j-pcph-6q9x)

---

## Cross-References

* [sigstore-go Dossier](../sigstore-go/README.md)
* [in-toto-golang Dossier](../in-toto-golang/README.md)
* [crun Dossier](../crun/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)