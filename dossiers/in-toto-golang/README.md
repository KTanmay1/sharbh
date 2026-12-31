# in-toto-golang

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [in-toto/in-toto-golang](https://github.com/in-toto/in-toto-golang) ([in-toto Docs](https://in-toto.io/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE` verified directly: `Copyright 2018 New York University`, Apache License 2.0; GitHub API returns `NOASSERTION` due to header formatting)
* **Language / Stack:** **Go** (`1.24.0`, `toolchain go1.24.2`) CNCF supply-chain layout, link, DSSE, and SLSA attestation library (`in-toto/attestation v1.1.2`, `go-securesystemslib v0.10.0`, `go-spiffe/v2 v2.6.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **in-toto-golang** (`in-toto/in-toto-golang`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `in-toto/in-toto-golang` | SPDX `Apache-2.0` | release `v0.11.0` | stars `154` | pushed `2026-11-16` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `in-toto` Go CLI subcommands for signing, recording, running, and verifying layouts/links. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`in-toto.io`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `154` stars, `61` forks, `40` open issues, and `11` open PRs on `in-toto/in-toto-golang` (`master` branch, HEAD `d73848d155` committed and pushed `2026-11-16`).
* **Verified releases:** Latest **`v0.11.0`** (`2026-05-04`), after `v0.10.0` (`2026-01-22`), `v0.9.0` (`2023-05-04`), and `v0.8.0` (`2023-04-25`).
* **Live Security Advisories (`2` historical, both patched, verified `2026-12-31`):** `GHSA-pmwq-pjrm-6p5r` `[medium]` (`2026-05-05`, patched `>= 0.11.0`) and `GHSA-vrxp-mg9f-hwf3` / `CVE-2021-41087` `[medium]` (`2021-09-21`, patched `0.3.0`); **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **License verification nuance (`NOASSERTION` -> `Apache-2.0`):** GitHub SPDX detection reports `NOASSERTION`, yet direct inspection of root `LICENSE` confirms standard **`Apache-2.0`** (`Copyright 2018 New York University`).
* **Supply-chain layout and link verification (`in_toto/`):** Verifies signed build-step metadata chaining materials, products, and authorized functionaries end to end.
* **DSSE envelope support (`v0.9.0`, `#228`):** Wraps `InTotoRun`, `InTotoRecord`, and `InTotoVerify` payloads in Dead Simple Signing Envelopes.
* **SLSA Provenance v1 (`v0.8.0`, `in-toto/attestation v1.1.2`):** Interoperates cleanly with modern protobuf/JSON provenance statements used across Sigstore and Tekton.
* **Artifact path matching (`shibumi/go-pathspec v1.3.0`):** Evaluates glob and negation inspection rules over build materials and products.
* **Consistent negation fix (`GHSA-pmwq-pjrm-6p5r`, `v0.11.0`):** Aligns negation rule behavior with `in-toto-python` so cross-language layout checks match (`>= 0.11.0`).
* **Historical path-matching fix (`GHSA-vrxp-mg9f-hwf3` / `CVE-2021-41087`, `0.3.0`):** Closes improper path matching that allowed bypasses on malformed link paths.
* **Crypto and workload identity (`go-securesystemslib v0.10.0`, `go-spiffe/v2 v2.6.0`):** Supports signing keys and SPIFFE workload identities alongside `google.golang.org/grpc v1.79.3`.
* **CLI and governance (`spf13/cobra v1.10.2`, `GOVERNANCE.md`, `MAINTAINERS.md`, `.golangci.yml`):** Ships CNCF-aligned governance, container definitions (`Dockerfile`), and strict Go lint configs.
* **Upstream supply-chain reach:** Consumed directly by `sigstore-go` (`v0.11.0`) and `tekton-chains` across Kubernetes CI/CD ecosystems.
* **Why Sharbh uses it as Interop:** Sharbh emits pure-Rust **`in-toto`** / DSSE / SLSA statements natively; **`in-toto-golang`** stays strictly an external Go **`Interop`** verifier pinned to `>= v0.11.0`.

```mermaid
flowchart LR
    Layout["Signed Layout + Functionary Keys"] --> Verify["in-toto-golang (v0.11.0)"]
    Link["DSSE Links / SLSA v1 (attestation v1.1.2)"] --> Verify
    Verify --> Rules["go-pathspec + Negation Fix (GHSA-pmwq-pjrm-6p5r)"]
    Rules --> Out["Verified Supply-Chain Verdict"]
    Sharbh["Sharbh / srx-verify (DSSE Parity Interop)"] -.->|"Shared Statement Format"| Link
```

---

## Release Notes and Feature Evolution

* **`v0.11.0` (`2026-05-04`, `master` `d73848d155` `2026-11-16`, `154` stars, `Apache-2.0`):** Updated dependencies (`#453`) and served as the patched floor for `GHSA-pmwq-pjrm-6p5r` (negation behavior parity with `in-toto-python`).
* **Multi-year release intervals:** Followed `v0.10.0` (`2026-01-22`, gRPC bump `#232`), `v0.9.0` (`2023-05-04`, DSSE `#228`), and `v0.8.0` (`2023-04-25`, SLSA v1).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Signed layout files, `.link` / DSSE attestation files, CLI flags (`run`, `record`, `sign`, `verify`), and Go API structs.
* **Trust scope:** Executes wrapped build commands under `in-toto run` and enforces supply-chain policy decisions under `verify`; negation mismatches (`GHSA-pmwq-pjrm-6p5r`) silently alter rule evaluation.
* **Keybindings:** None; Go library and non-interactive CLI.

---

## Developer Workflow Analysis

1. **Pin patched version floor:** Enforce `>= v0.11.0` across all Go consumers (`sigstore-go`, `tekton-chains`) to fix `GHSA-pmwq-pjrm-6p5r`.
2. **Verify license manually in SBOMs:** Map `in-toto/in-toto-golang` to **`Apache-2.0`** despite GitHub's `NOASSERTION` metadata quirk.
3. **Cross-test DSSE envelopes:** Validate Sharbh-emitted JSON/DSSE statements against `in-toto-golang` `v0.11.0`.
4. **Keep path rules simple:** Avoid tricky nested negation globs in shared cross-language layouts.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `154` stars, `61` forks, `40` open issues, and `11` open PRs on `in-toto/in-toto-golang` (`Apache-2.0`).
* **Verification latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (Go library/CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Historical Advisory 1 (`GHSA-pmwq-pjrm-6p5r`, `[medium]`, `2026-05-05`):** Inconsistent negation rule behavior between `in-toto-golang` and `in-toto-python`; patched in **`>= 0.11.0`**.
* **Historical Advisory 2 (`GHSA-vrxp-mg9f-hwf3` / `CVE-2021-41087`, `[medium]`, `2021-09-21`):** Improper path matching inside layout verification; patched in **`0.3.0`**.
* **Missing root `SECURITY.md`:** Relies on CNCF/org-level policy instead of a root `SECURITY.md` file.
* **GitHub SPDX `NOASSERTION` quirk:** Triggers false-positive warnings in automated license scanners that skip reading root `LICENSE`.

---

## Architectural Trade-offs and Limitations

* **Go reference library vs. pure-Rust emission:** Deeply embedded in CNCF Go tooling (`sigstore-go`, `tekton-chains`), yet outside Sharbh's pure-Rust core.
* **Multi-year release gap (2023–2026):** Nearly three years elapsed between `v0.9.0` (`2023-05-04`) and `v0.10.0` (`2026-01-22`).
* **Cross-language spec drift risk:** Subtle rule-matching divergence (`GHSA-pmwq-pjrm-6p5r`) shows why negative conformance test vectors are essential.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** (root `LICENSE`), CNCF governance. | GitHub SPDX reads `NOASSERTION` falsely. |
| DSSE, SLSA v1, SPIFFE, used by `sigstore-go`. | `2` path/negation GHSAs; sparse 2023–2026 tags. |

| Opportunities | Threats |
| :--- | :--- |
| Conformance oracle for Rust DSSE statements. | Cross-language rule drift (`in-toto-python`). |
| `v0.11.0` resolves `GHSA-pmwq-pjrm-6p5r`. | Unpinned Go consumers stay vulnerable. |

* **Strategic takeaway:** Keep **`in-toto-golang`** strictly as an external Go **`Interop`** verifier pinned to `>= v0.11.0`, while verifying **`Apache-2.0`** provenance directly from root `LICENSE`.

---

## Competitive Positioning and TCO

| Dimension | in-toto-golang (`v0.11.0`) | sigstore-go (`v1.4.2`) | tekton-chains (`v0.26.x`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.24.0`) | Go (`1.27.3`) | Go | Pure Rust |
| Primary role | Supply-chain layouts/DSSE | Sigstore bundle verifier | K8s build attestor | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** license; open standard prevents vendor lock-in across supply-chain verifiers.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Verifies build-step layouts and DSSE provenance links across multi-stage CI/CD pipelines.
* **SRE / operator:** Enforces SPIFFE-signed functionary attestations before promoting artifacts to production.
* **Developer:** Tests cross-language interoperability between Rust-emitted SLSA v1 statements and Go verifiers.
* **Switching costs and lock-in:** Low — uses open `in-toto` / DSSE / SLSA JSON specs; migration friction is low, and churn triggers include cross-language negation bugs or consolidating into pure-Rust verifiers.

---

## STRIDE Threat Model

| Category | Risk in in-toto-golang (`v0.11.0`) | Mitigation in Sharbh (`srx` / Verify Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Forged license classification (`NOASSERTION`) | Verify root `LICENSE` (`Apache-2.0`) directly |
| **Tampering** | Path/negation bypass (`GHSA-pmwq-pjrm-6p5r`, `CVE-2021-41087`) | Pin **`>= v0.11.0`** and test negative vectors |
| **Repudiation** | Unsigned build link metadata accepted | Require valid DSSE envelope signatures |
| **Information Disclosure** | Ambient env leaked into recorded step logs | Run `in-toto record` in secret-free sandboxes |
| **Denial of Service** | Unbounded attestation or glob expansion | Cap payload sizes and rule nesting depth |
| **Elevation of Privilege** | Layout accepts unauthorized functionary step | Pin explicit functionary keys and thresholds |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Negation mismatch (`GHSA-pmwq-pjrm-6p5r`) | Medium | Low | Bypassed layout inspection | Conformance test / scan | Upgrade to **`>= v0.11.0`** |
| Path-matching bypass (`CVE-2021-41087`) | Medium | Low | Unverified artifact accepted | Advisory monitor | Upgrade to **`>= 0.3.0`** (`v0.11.0`) |
| SBOM scanner flags `NOASSERTION` | Low | High | False-positive license gate | Manual `LICENSE` check | Record verified **`Apache-2.0`** override |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor CNCF / GitHub advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | CNCF, Kubernetes, and enterprise supply-chain security platform teams. |
| **Positioning & Messaging** | Official Go implementation of the CNCF `in-toto` supply-chain security framework. |
| **Distribution & Acquisition Channels** | Distributed via `in-toto/in-toto-golang` (`154` stars, `61` forks), pkg.go.dev, and `in-toto.io`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); CNCF graduated ecosystem project. |
| **Sales Motion & Adoption Loop** | Embedded directly inside `sigstore-go`, `tekton-chains`, and SLSA tooling. |
| **Ecosystem, Partnerships & Moats** | Deep CNCF backing, `SPIFFE` support, and canonical DSSE/SLSA v1 schemas. |
| **Retention, Expansion & Risks** | Essential plumbing; sparse 2023–2026 release rhythm underscores cross-impl testing needs. |

### Sharbh Counter-GTM Playbook

* **Schema parity over Go embedding:** Emit canonical DSSE / SLSA v1 statements in pure Rust rather than pulling Go dependencies into Sharbh.
* **Cross-impl negative tests:** Mirror `GHSA-pmwq-pjrm-6p5r` negation parity cases inside Sharbh verification tests.
* **License-truth discipline:** Confirm root `LICENSE` text directly whenever APIs report `NOASSERTION`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes in-toto-golang Effective Today

* Core CNCF **`Apache-2.0`** Go supply-chain library (`154` stars, `61` forks, `v0.11.0`) on Go `1.24.0`, implementing layouts, DSSE (`#228`), SLSA Provenance v1, `go-spiffe/v2`, `GOVERNANCE.md`, and patches for `GHSA-pmwq-pjrm-6p5r` (`>= 0.11.0`) and `CVE-2021-41087` (`0.3.0`).

### 2. How Sharbh Outperforms or Uses It

* **External conformance `Interop`:** Validates interoperability of Sharbh-generated DSSE and SLSA v1 attestations across Go CI verifiers.
* **Direct license verification:** Documents exact **`Apache-2.0`** text from root `LICENSE` despite GitHub's `NOASSERTION` quirk.
* **Pure-Rust runtime boundary:** Keeps Go `1.24`/`gRPC` stacks outside Sharbh's desktop and daemon binaries.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying on unverified SPDX auto-detection (`NOASSERTION`) without reading root `LICENSE` text.
* Divergent cross-language path/negation semantics (`GHSA-pmwq-pjrm-6p5r`) lacking shared negative test vectors.
* Missing root `SECURITY.md` disclosure file in foundational supply-chain verifiers.

---

## Primary Sources

* [in-toto/in-toto-golang Repository (Apache-2.0)](https://github.com/in-toto/in-toto-golang)
* [in-toto-golang `v0.11.0` Release Notes](https://github.com/in-toto/in-toto-golang/releases/tag/v0.11.0)
* [GHSA-pmwq-pjrm-6p5r Advisory](https://github.com/in-toto/in-toto-golang/security/advisories/GHSA-pmwq-pjrm-6p5r)
* [in-toto Documentation](https://in-toto.io/)

---

## Cross-References

* [sigstore-go Dossier](../sigstore-go/README.md)
* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [tekton-chains Dossier](../tekton-chains/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
