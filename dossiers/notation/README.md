# notation

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [notaryproject/notation](https://github.com/notaryproject/notation) | [notaryproject.dev](https://notaryproject.dev)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Go** (`go 1.24.0`, `cmd/notation`) CLI implementing Notary Project signing and verification (`notation-core-go v1.3.0`, `notation-go`, `notation-plugin-framework-go v1.0.0`, `tspclient-go`, `oras.land/oras-go/v2 v2.6.0`, `veraison/go-cose v1.3.0`, `cobra v1.9.1`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **notation** (`notaryproject/notation`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `notaryproject/notation` | SPDX `Apache-2.0` | release `v1.3.2` | stars `507` | pushed `2027-01-01` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships the `notation` CLI (`cmd/notation`) for signing, inspecting, and verifying OCI artifacts and blobs. |
| **TUI** | None | Non-interactive CLI binary only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site at `notaryproject.dev` only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `507` stars, `115` forks, and `86` open issues on `notaryproject/notation` (`main` branch, pushed `2027-01-01`).
* **Verified releases:** Latest stable **`v1.3.2`** (`2025-04-27`), plus prerelease **`v2.0.0-alpha.1`** (`2025-03-13`), **`v1.3.1`** (`2025-02-24`), and **`v1.3.0`** (`2025-01-21`).
* **Live Security Advisories (`2` published GHSAs, verified `2027-01-01`):** `GHSA-rvrx-rrwh-r9p6` (`CVE-2023-33958`, medium) and `GHSA-9m3v-v4r5-ppx7` (`CVE-2023-33957`, low); no root `SECURITY.md` file present in repository root listing.

---

## Core Concepts and Technical Mechanisms

* **Notary Project CLI (`cmd/notation`):** Organizes artifact operations across subcommands `sign`, `verify`, `inspect`, `list`, `blob`, `cert`, `key`, `login`, `logout`, `manifest`, `plugin`, `policy`, `registry`, and `version`.
* **COSE and JWS envelope support:** Delegates signature encoding and timestamp verification to `notation-core-go v1.3.0`, `veraison/go-cose v1.3.0`, and `tspclient-go`.
* **ORAS registry transport:** Reuses `oras.land/oras-go/v2 v2.6.0` and `github.com/opencontainers/image-spec v1.1.1` to attach and fetch OCI referrer signatures.
* **Extensible signer plugin framework:** Uses `notation-plugin-framework-go v1.0.0` so external KMS and HSM providers sign digests without exposing raw keys to the CLI.
* **Declarative trust policy (`policy`):** Evaluates trust stores and verification policies per registry scope before admission or deployment.
* **Indirect dependency surface:** Pulls `go-ldap/ldap/v3`, `Azure/go-ntlmssp`, `golang-jwt/jwt/v4`, and `fxamacker/cbor/v2` through transitive Go modules.
* **Why Sharbh uses it as Interop:** Sharbh builds pure-Rust artifact verification around `sigstore-rs` (`Foundation`). **`notation`** serves strictly as an optional **`Interop`** CLI for enterprises that require Notary Project v2 / X.509 trust stores.

```mermaid
flowchart LR
    CLI["notation CLI (cmd/notation)"] --> Core["notation-core-go + go-cose"]
    CLI --> Plugin["notation-plugin-framework-go (KMS/HSM)"]
    CLI --> Policy["Trust Policy + Cert Store"]
    Core --> ORAS["oras-go/v2 (OCI Referrers)"]
    ORAS --> Reg["OCI Registry"]
    Sharbh["Sharbh / srx-sandbox (Interop)"] --> CLI
```

---

## Release Notes and Feature Evolution

* **`v1.3.2` (`2025-04-27`, `Apache-2.0`):** Latest stable patch release in the `v1.3.x` series after `v1.3.1` (`2025-02-24`) and `v1.3.0` (`2025-01-21`).
* **`v2.0.0-alpha.1` (`2025-03-13`):** Early prerelease branch; `go.mod` declares module path `github.com/notaryproject/notation/v2` on `go 1.24.0`.
* **Maintenance cadence gap:** Open issue `#1385` (`2026-11-18`) proposes shipping a new patch release and automating release cuts, reflecting the 20-month gap since `v1.3.2`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration commands:** Manage credentials (`login`, `logout`), signing keys (`key`), X.509 certificates (`cert`), signer extensions (`plugin`), and verification rules (`policy`) through CLI subcommands.
* **Trust scope:** Verification requires explicit trust policy configuration and bounded `maxSignatureAttempts` to stop endless-data loops (`CVE-2023-33958`).
* **Keybindings:** Non-interactive CLI binary only; no interactive terminal shortcuts.

---

## Developer Workflow Analysis

1. **Install and configure trust store:** Authenticate via `notation login`, import root CA certificates with `notation cert`, and configure `notation policy`.
2. **Sign artifact or blob:** Invoke `notation sign` (OCI image or artifact) or `notation blob sign` with a local key or KMS plugin.
3. **Verify in CI/CD:** Run `notation verify` with pinned `v1.3.2+` settings and bounded signature-attempt limits.
4. **Inspect referrer chains:** Use `notation list` and `notation inspect` when debugging multi-signature registries.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `507` stars, `115` forks, and `86` open issues on `notaryproject/notation` (`Apache-2.0`).
* **Advisory history:** `2` published GHSAs (`0` high/critical, `1` medium, `1` low, both disclosed in `2023`).
* **Sign/verify latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Endless-data DoS (`GHSA-rvrx-rrwh-r9p6` / `CVE-2023-33958`, medium, `2023-06-06`):** Default `maxSignatureAttempts` in `notation verify` allowed an endless data attack on untrusted registries.
* **Signature-count DoS (`GHSA-9m3v-v4r5-ppx7` / `CVE-2023-33957`, low, `2023-06-06`):** High numbers of attached artifact signatures triggered denial of service.
* **Credential leak in plugin installer (`#1378`, open `2026-10-26`):** `plugin install --url` prints URL passwords inside output messages.
* **Spurious overwrite warning (`#1380`, open `2026-11-03`):** `notation blob sign --force` warns about overwriting a signature file that does not exist.
* **Release automation lag (`#1385`, open `2026-11-18`):** Maintainers still debate shipping a patch release over a year after `v1.3.2`.

---

## Architectural Trade-offs and Limitations

* **X.509 / PKI governance vs. keyless simplicity:** Enterprise PKI trust stores fit regulated teams yet demand more lifecycle overhead than OpenSSF Sigstore OIDC flows.
* **Go binary + plugin subprocess model:** External plugins isolate KMS secrets but widen CLI surface area (for example, `#1378` URL password output).
* **Slow stable release cycle:** Active commits reached `2027-01-01`, yet the latest tagged stable binary remains `v1.3.2` (`2025-04-27`).

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, CNCF Notary Project standard. | No stable release since `v1.3.2` (`2025-04-27`). |
| Plugin framework keeps KMS/HSM keys external. | `#1378` leaks URL password during plugin install. |

| Opportunities | Threats |
| :--- | :--- |
| `v2` branch modernizes CLI on `go 1.24.0`. | Sigstore/Cosign dominates developer mindshare. |
| Broad OCI referrer adoption via `oras-go/v2`. | Transitive `oras-go` and LDAP deps expand audits. |

* **Strategic takeaway:** Keep **`notation`** strictly as an optional **`Interop`** verification target; rely on `sigstore-rs` (`Foundation`) and pure-Rust policy checks for Sharbh's default supply chain.

---

## Competitive Positioning and TCO

| Dimension | notation (`v1.3.2`) | cosign (ref) | oras-go (`v3.1.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.24.0`) | Go | Go (`1.26.0`) | Pure Rust |
| Primary role | Notary v2 artifact signing | Sigstore signing CLI | OCI artifact Go SDK | Local-first ADE |
| Published GHSAs | `2` (`2023`) | Refer to dossier | `16` (all `2026`) | N/A |

* **Operational TCO:** `$0` permissive license; PKI certificate management and `v1`/`v2` release tracking add operator effort.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Signs OCI artifacts and standalone blobs with X.509 certificates and KMS plugins.
* **Security engineer:** Enforces scoped trust policies and inspects COSE/JWS envelopes before release promotion.
* **SRE / operator:** Tracks `v1.3.2` vs. `v2` upgrade timelines and audits `maxSignatureAttempts` caps.
* **Developer:** Runs `notation verify` in CI pipelines without handling raw signing keys.
* **Switching costs and lock-in:** Moderate — OCI referrer layout is open, but existing X.509 PKI trust policies and KMS plugin configs require mapping when moving to Sigstore; churn triggers include slow patch releases (`#1385`) and credential-leak bugs (`#1378`).

---

## STRIDE Threat Model

| Category | Risk in notation (`v1.3.2`) | Mitigation in Sharbh (`srx` / Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Misconfigured trust store accepts untrusted certs | Fail closed on missing or expired root certs |
| **Tampering** | Unsigned blob or manifest substitution | Verify digest + signature in isolated worker |
| **Repudiation** | Missing timestamp authority verification | Record signed receipt hash in audit log |
| **Information Disclosure** | URL password printed by `plugin install --url` (`#1378`) | Redact URLs and keep secrets outside child CLI |
| **Denial of Service** | Endless data / excess signatures (`CVE-2023-33958`, `CVE-2023-33957`) | Cap signature count and download bytes |
| **Elevation of Privilege** | Malicious external signer plugin binary | Allowlist pinned plugin digests and sandbox |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `plugin install --url` exposes credentials | High | Medium | Registry or plugin secret leak | Log redaction audit | Rotate secret; pass tokens via env/stdin |
| Unbounded signature verification DoS | Medium | Low | CI hang or memory exhaustion | Timeout / byte cap | Pin `v1.3.2+` and enforce strict limits |
| Stale `v1.3.2` misses upstream fixes | Medium | Medium | Unpatched dependency risk | Release monitor | Track `oras-go` and `notation` tags |
| Spurious `--force` warning breaks scripts | Low | Low | Noisy release logs | CI stderr check | Ignore warning until patch ships |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Regulated enterprises, cloud registries, and teams standardized on X.509/Notary v2. |
| **Positioning & Messaging** | CNCF CLI tool for standards-based signing and verification of OCI artifacts and blobs. |
| **Distribution & Acquisition Channels** | Distributed via `notaryproject/notation` (`507` stars, `115` forks), GitHub Releases, and CNCF docs. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); backed by cloud registry vendors. |
| **Sales Motion & Adoption Loop** | Bundled into enterprise container registry workflows and HSM/KMS plugin ecosystems. |
| **Ecosystem, Partnerships & Moats** | Deep alignment with OCI Referrers, `oras-go`, COSE, and enterprise X.509 tooling. |
| **Retention, Expansion & Risks** | Strong specification backing, offset by slow stable release cadence (`#1385`) vs. Cosign. |

### Sharbh Counter-GTM Playbook

* **Zero-secret child invocation:** Keep plugin URLs and registry credentials outside child process arguments so issues like `#1378` cannot leak secrets.
* **Pure-Rust default verification:** Use `sigstore-rs` (`Foundation`) by default and invoke `notation` only when enterprise policies demand Notary v2.
* **Hard bounded verification:** Enforce strict byte, timeout, and signature-count caps across all external artifact checks.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes notation Effective Today

* Standard CNCF **`Apache-2.0`** CLI (`507` stars, `v1.3.2`) uniting COSE/JWS envelopes, OCI referrer storage via `oras-go/v2`, and external KMS signer plugins.

### 2. How Sharbh Outperforms or Uses It

* **Optional Notary v2 `Interop`:** Calls `notation verify` inside a secret-free sandbox only for repositories that enforce Notary Project trust policies.
* **Default pure-Rust verifier:** Relies on `sigstore-rs` (`Foundation`) for lower memory overhead and zero Go runtime coupling.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Printing raw credentialed URLs inside CLI error or status messages (`#1378`).
* Unbounded verification attempts against untrusted registries (`CVE-2023-33958`, `CVE-2023-33957`).
* Long gaps between tagged stable releases (`#1385`) while `main` tracks `v2` modules.

---

## Primary Sources

* [notaryproject/notation Repository (Apache-2.0)](https://github.com/notaryproject/notation)
* [Notary Project Documentation](https://notaryproject.dev)
* [notation `v1.3.2` Release Notes](https://github.com/notaryproject/notation/releases/tag/v1.3.2)
* [notation Security Advisories (`2` GHSAs)](https://github.com/notaryproject/notation/security/advisories)
* [Issue `#1378`: `plugin install --url` password exposure](https://github.com/notaryproject/notation/issues/1378)

---

## Cross-References

* [oras-go Dossier](../oras-go/README.md)
* [oras Dossier](../oras/README.md)
* [cosign Dossier](../cosign/README.md)
* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
