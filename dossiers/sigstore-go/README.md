# sigstore-go

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [sigstore/sigstore-go](https://github.com/sigstore/sigstore-go)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Go** (`1.27.3`) OpenSSF Sigstore bundle signing and verification library (`go-tuf/v2`, `rekor-tiles/v2`, `timestamp-authority/v2`, `in-toto-golang`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **sigstore-go** (`sigstore/sigstore-go`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `sigstore/sigstore-go` | SPDX `Apache-2.0` | release `v1.4.2` | stars `99` | pushed `2026-12-28` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Ships verification/signing examples and Go library APIs consumed by external CLIs. |
| **TUI** | None | Library crate/module only; no terminal UI. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `99` stars, `68` forks, `33` open issues, and `17` open PRs on `sigstore/sigstore-go` (`main` branch, HEAD `6d9f61911c` committed `2026-12-23`, pushed `2026-12-28`).
* **Verified releases:** Latest **`v1.4.2`** (`2026-12-15`), after `v1.4.1` (`2026-11-22`), `v1.4.0` (`2026-10-29`), and `v1.3.0` (`2026-07-30`).
* **Live Security Advisories (`3` historical, all patched, verified `2026-12-31`):** `GHSA-wqqc-jjcq-vfxm` / `CVE-2026-54787` `[low]` (patched `v1.2.1`), `GHSA-9vcr-p3rj-q5q6` / `CVE-2026-49834` `[medium]` (patched `v1.2.0`), `GHSA-cq38-jh5f-37mq` / `CVE-2024-45395` `[low]` (patched `0.6.1`); **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **ECDSA P-384 key support (`v1.4.2`, `2026-12-15`):** Prepares Go verifiers for Sigstore public-good infrastructure migration to P-384 keys.
* **PEP 740 PyPI attestation example (`#654`, `v1.4.0`):** Demonstrates verifying Python package provenance attestations alongside transient TUF download retries.
* **Tiled transparency log support (`rekor-tiles/v2 v2.4.11`, `rekor v1.6.6`):** Integrates both classic Rekor logs and tiled Merkle transparency logs (`transparency-dev/formats`, `merkle`).
* **RFC 3161 timestamp authority client (`timestamp-authority/v2 v2.2.2`, `digitorus/timestamp`):** Verifies signed artifact timestamps independently of short-lived Fulcio certificates.
* **TUF trusted-root updates (`theupdateframework/go-tuf/v2 v2.6.0`):** Refreshes Sigstore trust roots securely with anti-rollback metadata checks.
* **in-toto & JCS canonicalization (`in-toto/attestation v1.2.0`, `in-toto-golang v0.11.0`, `cyberphone/json-canonicalization`):** Validates DSSE envelopes and canonical JSON payloads across supply-chain verifiers.
* **AI policy governance (`AGENTS.md`, `#692`, `v1.4.1`):** Adds explicit repository instructions for coding agents alongside `SUPPORT.md` and `.golangci.yaml`.
* **Protobuf wire parity (`sigstore/protobuf-specs v0.5.3`, `google.golang.org/protobuf v1.36.12`):** Shares strict Sigstore Bundle wire schemas across Rust, Go, and Python implementations.
* **Multi-log threshold fix (`GHSA-9vcr-p3rj-q5q6` / `CVE-2026-49834`):** Closes a bypass where one compromised transparency log satisfied multi-log verification thresholds (patched `v1.2.0`).
* **Timestamp & endless-data fixes (`CVE-2026-54787`, `CVE-2024-45395`):** Enforces signing-key validity checks against timestamps (`v1.2.1`) and bounds untrusted input loops (`0.6.1`).
* **Why Sharbh uses it as Interop:** Sharbh embeds pure-Rust **`sigstore-rs`** (`Foundation`); **`sigstore-go`** serves strictly as an external Go **`Interop`** verifier sharing identical Sigstore Bundle wire formats.

```mermaid
flowchart LR
    Bundle["Sigstore Bundle (protobuf-specs v0.5.3)"] --> Verify["sigstore-go Verifier (v1.4.2, P-384)"]
    Verify --> TUF["go-tuf/v2 Trust Root"]
    Verify --> Rekor["rekor v1.6.6 / rekor-tiles/v2"]
    Verify --> TSA["timestamp-authority/v2"]
    Verify --> InToto["in-toto-golang v0.11.0 / DSSE"]
    Sharbh["Sharbh / sigstore-rs (Foundation Parity)"] -.->|"Shared Bundle Format"| Bundle
```

---

## Release Notes and Feature Evolution

* **`v1.4.2` (`2026-12-15`, `main` `6d9f61911c`, `99` stars, `Apache-2.0`):** Added ECDSA P-384 key support for upcoming Sigstore public-good root rotations.
* **Active late-2026 cadence:** Followed `v1.4.1` (`2026-11-22`, `AGENTS.md` `#692`), `v1.4.0` (`2026-10-29`, PEP 740 `#654`, TUF retry), and `v1.3.0` (`2026-07-30`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Go verification APIs (`verify.NewVerifier`, `verify.NewPolicy`), TUF metadata options, and trusted-root JSON bundles (`protobuf-specs`).
* **Trust scope:** Cryptographic trust root module — misconfigured log thresholds (`CVE-2026-49834`) or unpatched key-validity checks (`CVE-2026-54787`) undermine signature verification guarantees entirely.
* **Keybindings:** None; Go verification library.

---

## Developer Workflow Analysis

1. **Pin patched release floor:** Require `>= v1.4.2` in Go consumers to clear all three historical GHSAs and gain ECDSA P-384 support.
2. **Verify bundle parity:** Cross-test bundles emitted by pure-Rust `sigstore-rs` against `sigstore-go` `v1.4.2+` in interop tests.
3. **Require multi-log quorum:** Verify distinct log IDs when enforcing transparency-log thresholds (`CVE-2026-49834`).
4. **Refresh TUF roots safely:** Keep transient retry handling (`v1.4.0`) bounded with strict expiration checks.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `99` stars, `68` forks, `33` open issues, and `17` open PRs on `sigstore/sigstore-go` (`Apache-2.0`) — high fork-to-star ratio reflects core infrastructure dependency reach.
* **Verification latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (Go library module).

---

## Security Posture, CVEs, and User Pain Points

* **Historical Advisory 1 (`GHSA-9vcr-p3rj-q5q6` / `CVE-2026-49834`, `[medium]`, `2026-06-04`):** Multi-log threshold bypass via a single compromised log; patched in **`v1.2.0`**.
* **Historical Advisory 2 (`GHSA-wqqc-jjcq-vfxm` / `CVE-2026-54787`, `[low]`, `2026-06-09`):** Failed to verify signature timestamps against signing-key validity period; patched in **`v1.2.1`**.
* **Historical Advisory 3 (`GHSA-cq38-jh5f-37mq` / `CVE-2024-45395`, `[low]`, `2024-09-04`):** Unbounded loop over untrusted input (endless data attack); patched in **`0.6.1`**.
* **Missing root `SECURITY.md`:** Relies on org-level Sigstore disclosure rather than a root `SECURITY.md` file.

---

## Architectural Trade-offs and Limitations

* **Go reference library vs. pure-Rust `sigstore-rs`:** Often receives public-good features first (`rekor-tiles/v2`, ECDSA P-384), yet requires a Go `1.27.3` runtime outside Sharbh's Rust core.
* **Deep dependency tree:** Pulls dozens of crypto, OpenAPI, TUF, and protobuf Go modules needing constant Dependabot upkeep.
* **Cross-implementation verification parity:** Critical for keeping Rust `sigstore-rs` and Go `sigstore-go` aligned on rejecting invalid bundles.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, OpenSSF reference, P-384 (`v1.4.2`). | `3` historical GHSAs (all patched `>= v1.2.1`). |
| `rekor-tiles/v2`, `go-tuf/v2`, `in-toto` parity. | Heavy Go dep tree, Go `1.27.3`, no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Gold-standard cross-check for `sigstore-rs`. | Multi-log/timestamp logic bugs erode trust. |
| PEP 740 attestation adoption (`#654`). | Outdated pins stay exposed to `CVE-2026-49834`. |

* **Strategic takeaway:** Keep **`sigstore-go`** strictly as an external Go **`Interop`** verifier and conformance oracle for pure-Rust **`sigstore-rs`** (`Foundation`).

---

## Competitive Positioning and TCO

| Dimension | sigstore-go (`v1.4.2`) | sigstore-rs (`>= v0.16.0`) | in-toto-golang (`v0.11.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Foundation`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.27.3`) | Pure Rust | Go (`1.24.0`) | Pure Rust |
| Primary role | Go Sigstore verifier | Rust Sigstore SDK | Supply-chain layouts/DSSE | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** license; reduces cross-language attestation integration errors dramatically.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Verifies keyless Sigstore bundles and PEP 740 attestations inside Go-based CI admission controllers.
* **SRE / operator:** Audits `rekor-tiles/v2` and ECDSA P-384 root rotations cleanly across supply-chain pipelines.
* **Developer:** Cross-validates bundles generated by Rust `sigstore-rs` against the official Go reference verifier.
* **Switching costs and lock-in:** Low — uses open `sigstore/protobuf-specs` bundles; migration friction stays small across conformant SDKs, and churn triggers include unpatched CVEs, Go `1.27.3` toolchain friction, or consolidating into pure-Rust `sigstore-rs`.

---

## STRIDE Threat Model

| Category | Risk in sigstore-go (`v1.4.2`) | Mitigation in Sharbh (`srx` / `sigstore-rs`) |
| :--- | :--- | :--- |
| **Spoofing** | Expired key signature accepted (`CVE-2026-54787`) | Pin **`>= v1.4.2`**; validate key validity periods |
| **Tampering** | Single compromised log bypasses quorum (`CVE-2026-49834`) | Enforce distinct log IDs in `>= v1.2.0` / `sigstore-rs` |
| **Repudiation** | Missing transparency inclusion proof | Require verified Rekor/TSA bundle fields |
| **Information Disclosure** | Ambient proxy creds leaked on TUF refresh | Run verifiers in secret-free network-scoped jobs |
| **Denial of Service** | Endless data loop (`CVE-2024-45395`) | Pin **`>= 0.6.1`** (`>= v1.4.2`) with byte caps |
| **Elevation of Privilege** | Outdated `in-toto-golang` negation bug | Pull `in-toto-golang >= v0.11.0` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Multi-log bypass (`CVE-2026-49834`) | High | Low | Forged artifact verification | Dependency audit | Upgrade to **`>= v1.2.0`** (`v1.4.2`) |
| Timestamp key-validity miss (`CVE-2026-54787`) | Medium | Low | Expired-key bundle accepted | Advisory monitor | Upgrade to **`>= v1.2.1`** (`v1.4.2`) |
| Endless-data input loop (`CVE-2024-45395`) | Medium | Low | Verifier CPU/RAM exhaustion | Timeout / scan | Upgrade to **`>= 0.6.1`** (`v1.4.2`) |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Follow OpenSSF Sigstore advisory feed |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Go supply-chain security teams, admission controllers, and package registries. |
| **Positioning & Messaging** | Canonical Go verification library for OpenSSF Sigstore bundles and attestations. |
| **Distribution & Acquisition Channels** | Distributed via `sigstore/sigstore-go` (`99` stars, `68` forks), pkg.go.dev, and GitHub Releases. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); governed by OpenSSF Sigstore. |
| **Sales Motion & Adoption Loop** | Adopted directly by `cosign`, GitHub CLI attestation verification, and CNCF tooling. |
| **Ecosystem, Partnerships & Moats** | First-mover access to `protobuf-specs`, `rekor-tiles/v2`, and P-384 transitions. |
| **Retention, Expansion & Risks** | Critical ecosystem plumbing; demands rapid response to verifier logic CVEs. |

### Sharbh Counter-GTM Playbook

* **Rust-first core:** Ship pure-Rust **`sigstore-rs`** (`Foundation`, `default-features = false`) inside Sharbh rather than embedding Go.
* **Conformance oracle:** Test Sharbh-generated bundles against `sigstore-go >= v1.4.2` to enforce cross-language wire parity.
* **Watch vulnerability classes:** Mirror `CVE-2026-49834` and `CVE-2026-54787` regression tests inside Sharbh's Rust verifier suite.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes sigstore-go Effective Today

* Authoritative **`Apache-2.0`** Go verification library (`99` stars, `68` forks, `v1.4.2`) on Go `1.27.3`, delivering ECDSA P-384 support (`v1.4.2`), PEP 740 attestation examples (`#654`), `rekor-tiles/v2`, `go-tuf/v2`, `AGENTS.md`, and prompt patches for `CVE-2026-49834`, `CVE-2026-54787`, and `CVE-2024-45395`.

### 2. How Sharbh Outperforms or Uses It

* **Conformance `Interop` oracle:** Cross-verifies Sharbh's pure-Rust `sigstore-rs` bundles against the OpenSSF Go reference implementation.
* **Zero Go runtime in core:** Keeps Sharbh binaries pure Rust and small (`<= 180 MiB` PSS).
* **Hardened test transfer:** Converts upstream Go advisory classes (`CVE-2026-49834`, `CVE-2026-54787`) into Rust negative tests.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Accepting unverified multi-log threshold duplicates or skipping signing-key validity checks against timestamps.
* Carrying heavy Go OpenAPI/TUF dependency graphs into core desktop/CLI runtimes.
* Missing root `SECURITY.md` file inside security-critical verification repositories.

---

## Primary Sources

* [sigstore/sigstore-go Repository (Apache-2.0)](https://github.com/sigstore/sigstore-go)
* [sigstore-go `v1.4.2` Release Notes](https://github.com/sigstore/sigstore-go/releases/tag/v1.4.2)
* [GHSA-9vcr-p3rj-q5q6 / CVE-2026-49834 Advisory](https://github.com/sigstore/sigstore-go/security/advisories/GHSA-9vcr-p3rj-q5q6)
* [GHSA-wqqc-jjcq-vfxm / CVE-2026-54787 Advisory](https://github.com/sigstore/sigstore-go/security/advisories/GHSA-wqqc-jjcq-vfxm)

---

## Cross-References

* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [in-toto-golang Dossier](../in-toto-golang/README.md)
* [go-tuf Dossier](../go-tuf/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
