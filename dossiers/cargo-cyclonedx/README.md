# cargo-cyclonedx

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [CycloneDX/cyclonedx-rust-cargo](https://github.com/CycloneDX/cyclonedx-rust-cargo) | [cyclonedx.org](https://cyclonedx.org/)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (workspace `LICENSE` + `NOTICE`) and **`Apache-2.0 AND MIT`** (`cargo-cyclonedx/Cargo.toml`, per `#864`)
* **Language / Stack:** **Rust** (`edition = "2021"`, MSRV `1.86.0`, `resolver = "2"`) OWASP CycloneDX SBOM generator (`cargo-cyclonedx`, `cyclonedx-bom 0.9.0`, `cyclonedx-bom-macros`, `cargo-lock 11.0.1`, `cargo_metadata 0.23.1`, `purl 0.2.0`, `clap 4.4.11`, `pathdiff`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-cyclonedx** (`CycloneDX/cyclonedx-rust-cargo`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `CycloneDX/cyclonedx-rust-cargo` | SPDX `Apache-2.0` | release `cargo-cyclonedx-0.5.10` | stars `193` | pushed `2026-12-28` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo cyclonedx` generating JSON/XML CycloneDX SBOM documents from Cargo workspaces and `Cargo.lock`. |
| **TUI** | None | Non-interactive CLI and Rust libraries (`cyclonedx-bom`) only. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Specification and ecosystem docs at `cyclonedx.org` only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `193` stars, `77` forks, and `57` open issues on `CycloneDX/cyclonedx-rust-cargo` (`main` branch, pushed `2026-12-28`).
* **Verified releases:** Latest **`cargo-cyclonedx-0.5.10`** (`2026-11-10`) and **`cyclonedx-bom-0.9.0`** (`2026-11-06`), after **`cargo-cyclonedx-0.5.9`** (`2026-03-19`), **`cyclonedx-bom-0.8.1`** (`2026-03-19`), and **`cargo-cyclonedx-0.5.8`** (`2026-03-12`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** No root `SECURITY.md` file present; ships `LICENSE`, `NOTICE`, `CODEOWNERS`, and `CONTRIBUTING.md`.

---

## Core Concepts and Technical Mechanisms

* **Three-crate OWASP workspace:** Splits `cargo-cyclonedx` (CLI generator), `cyclonedx-bom 0.9.0` (spec model/serialization), and `cyclonedx-bom-macros`.
* **Cargo graph + lockfile fusion:** Pairs `cargo_metadata 0.23.1` with `cargo-lock 11.0.1` to emit accurate dependency graphs, checksums, and resolved versions.
* **Package URL (`purl`) generation:** Uses `purl 0.2.0` (`default-features = false, features = ["package-type"]`) to emit standard `pkg:cargo/` identifiers.
* **Attested binary distribution:** Configured via `cargo-dist 0.34.0` with `github-attestations = true` across Linux (`gnu`/`musl`), macOS (`aarch64`), and Windows (`msvc`).
* **Dual license quirk (`#864`):** Root workspace declares `Apache-2.0`, while `cargo-cyclonedx/Cargo.toml` declares **`Apache-2.0 AND MIT`** (conjunctive, referencing issue `#864`).
* **CLI and logging foundation:** Uses `clap 4.4.11`, `anyhow 1.0.75`, `env_logger 0.11.0`, `once_cell 1.18.0`, `percent-encoding 2.3.1`, and `pathdiff 0.2.1` (`camino`).
* **MSRV and edition baseline:** Targets `edition = "2021"` and `rust-version = "1.86.0"` with thin LTO release builds.
* **Spec compliance tracking (`#917`):** Maintains an active open tracker auditing conformance against evolving CycloneDX specification versions.
* **CBOM roadmap (`#909`):** Tracks optional CycloneDX `1.7` Cryptographic Bill of Materials (`CBOM`) output for cryptographic Cargo dependencies.
* **Why Sharbh uses it as Interop:** Sharbh validates dependencies natively via `cargo deny` and `cargo audit`; **`cargo-cyclonedx`** serves as an optional **`Interop`** SBOM exporter for enterprise compliance bundles.

```mermaid
flowchart LR
    Lock["Cargo.lock + cargo_metadata 0.23.1"] --> Cli["cargo-cyclonedx 0.5.10"]
    Cli --> Purl["purl 0.2.0 (pkg:cargo/)"]
    Cli --> Bom["cyclonedx-bom 0.9.0"]
    Bom --> Out["CycloneDX JSON / XML SBOM"]
    Sharbh["Sharbh / Release Attestations (Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`cargo-cyclonedx-0.5.10` (`2026-11-10`) & `cyclonedx-bom-0.9.0` (`2026-11-06`):** Latest coordinated releases updating the underlying BOM crate to `0.9.0` and shipping `cargo-dist 0.34.0` binaries.
* **2026 spring patches:** Shipped `cargo-cyclonedx-0.5.9` / `cyclonedx-bom-0.8.1` (`2026-03-19`) and `cargo-cyclonedx-0.5.8` (`2026-03-12`).
* **Lockfile refresh task (`#903`):** Open issue tracks refreshing dependency versions inside the published `cargo-cyclonedx` lockfile.

---

## Application Settings, Keybindings, and Configuration Schema

* **Distribution config:** `[workspace.metadata.dist]` configures `shell`/`powershell` installers, six target triples, `cargo-dist-version = "0.34.0"`, and `github-attestations = true`.
* **Trust scope:** Read-only analyzer of local `Cargo.toml` and `Cargo.lock`; emits SBOM files without modifying source trees.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Generate workspace SBOM:** Run `cargo cyclonedx` with `--locked` metadata in release CI pipelines.
2. **Attach attested provenance:** Pair emitted CycloneDX JSON/XML files with GitHub Attestations or Sigstore bundles.
3. **Feed enterprise VEX/policy tools:** Import `pkg:cargo/` components into downstream compliance scanners.
4. **Track `#903` and `#917`:** Verify published lockfile freshness and CycloneDX schema compliance across releases.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `193` stars, `77` forks, and `57` open issues on `CycloneDX/cyclonedx-rust-cargo`.
* **Advisory history:** `0` published GHSAs verified `2027-01-02`.
* **SBOM generation latency & file size:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory record verified `2027-01-02`.
* **Stale published lockfile (`#903`, open `2026-11-27`):** Users request refreshed dependency versions inside the shipped lockfile.
* **Spec drift (`#917`, open `2026-12-15`):** Ongoing effort required to track CycloneDX `1.6`/`1.7` fields including CBOM (`#909`).
* **Missing root `SECURITY.md`:** Relies on OWASP CycloneDX org disclosure channels rather than a local file.

---

## Architectural Trade-offs and Limitations

* **Lockfile metadata vs. binary truth:** Captures Cargo dependency intent well but cannot inspect linked system C libraries automatically.
* **Pre-1.0 crate churn:** `cyclonedx-bom` moved from `0.8.1` to `0.9.0` inside `2026`, breaking downstream library consumers periodically.
* **Conjunctive license (`#864`):** `Apache-2.0 AND MIT` requires keeping both license notices when redistributing `cargo-cyclonedx`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| OWASP CycloneDX standard; `github-attestations`. | `57` open issues; stale lockfile (`#903`). |
| Pure Rust, `0` GHSAs, `pkg:cargo/` `purl` output. | Misses linked C libs; `Apache-2.0 AND MIT` quirk. |

| Opportunities | Threats |
| :--- | :--- |
| CycloneDX `1.7` CBOM (`#909`) for crypto audits. | Competing SPDX generators dominate some regs. |
| Pairs directly with `cargo-deb` and Sigstore. | Slow spec-compliance catch-up (`#917`). |

* **Strategic takeaway:** Run **`cargo-cyclonedx`** as an optional **`Interop`** release-artifact generator when enterprise buyers request OWASP CycloneDX SBOMs alongside Sharbh's native `cargo-deny` receipts.

---

## Competitive Positioning and TCO

| Dimension | cargo-cyclonedx (`0.5.10`) | cargo-supply-chain (`v0.3.9`) | cargo-auditable (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** / **`Apache-2.0 AND MIT`** | **`Apache-2.0`**, **`MIT`**, **`Zlib`** | Refer to dossier | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust (`edition = "2018"`) | Rust | Pure Rust |
| Primary role | CycloneDX SBOM generator | Crates.io publisher audit | Embedded binary SBOM | Local-first ADE |
| Published GHSAs | `0` | `0` | Refer to dossier | N/A |

* **Operational TCO:** `$0` permissive OSS; automated via `cargo-dist` with `github-attestations`, needing only periodic schema tracking (`#917`).

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Security engineer:** Produces compliant CycloneDX JSON/XML SBOMs and tracks upcoming CBOM crypto audits (`#909`).
* **Platform engineer:** Publishes attested SBOM artifacts alongside `.deb` and tarball releases.
* **SRE / operator:** Matches production release alerts quickly against `pkg:cargo/` component inventories.
* **Developer:** Runs `cargo cyclonedx` locally to preview dependency license and version metadata.
* **Switching costs and lock-in:** Very low — CycloneDX JSON/XML is an open OWASP standard portable to `syft`, `trivy`, and SPDX converters.

---

## STRIDE Threat Model

| Category | Risk in cargo-cyclonedx (`0.5.10`) | Mitigation in Sharbh (`srx` Release) |
| :--- | :--- | :--- |
| **Spoofing** | Forged SBOM detached from release binary | Attach SBOM via Sigstore / GitHub Attestation |
| **Tampering** | Stale `Cargo.lock` skews emitted inventory | Enforce `--locked` builds before export |
| **Repudiation** | Missing tool version in compliance bundle | Pin `cargo-cyclonedx-0.5.10+` hash |
| **Information Disclosure** | Private crate names leaked in public SBOM | Restrict internal SBOM publication scope |
| **Denial of Service** | Huge workspace XML bloats CI artifacts | Prefer compact JSON output and compress |
| **Elevation of Privilege** | Unreported linked C library CVE | Pair with `cargo-auditable` / OS scanner |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Spec mismatch fails buyer validator (`#917`) | Medium | Medium | Compliance rejection | Schema validation CI | Pin compatible CycloneDX spec version |
| Stale lockfile inside CLI release (`#903`) | Low | Medium | Transitive CVE alert | `cargo audit` | Build from locked audited source |
| Missing C/system library entries | Medium | High | Blind spot in SBOM | Container scan diff | Combine with OS image scanner |
| License notice omission (`#864`) | Low | Low | Policy warning | `cargo deny` check | Include both `Apache-2.0` and `MIT` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Regulated Rust enterprises, government contractors, and security-compliance teams. |
| **Positioning & Messaging** | Official OWASP CycloneDX SBOM generator for Cargo projects. |
| **Distribution & Acquisition Channels** | Distributed via crates.io, `cargo-dist` attested releases, and `CycloneDX/cyclonedx-rust-cargo` (`193` stars). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** / **`MIT`** OSS (`$0`); backed by OWASP CycloneDX community. |
| **Sales Motion & Adoption Loop** | Adopted directly to satisfy enterprise SBOM mandates and EU CRA / EO compliance. |
| **Ecosystem, Partnerships & Moats** | Official `cyclonedx-bom` crate plus `purl` and GitHub Attestation support. |
| **Retention, Expansion & Risks** | Durable standard backing; `57` open issues and CBOM/spec pace (`#909`, `#917`) need work. |

### Sharbh Counter-GTM Playbook

* **Attested release SBOMs:** Invoke `cargo-cyclonedx` inside optional compliance release steps and bind outputs via `sigstore-rs`.
* **Pair with `cargo-supply-chain`:** Combine component inventory with human publisher concentration diffs.
* **Cover native deps too:** Supplement Cargo-level SBOMs with container/OS layer scans when bundling native libraries.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-cyclonedx Effective Today

* Official OWASP pure-Rust SBOM generator (`193` stars, `0.5.10`, `0` GHSAs) shipping `cyclonedx-bom 0.9.0`, `pkg:cargo/` `purl`, and `cargo-dist` GitHub Attestations.

### 2. How Sharbh Outperforms or Uses It

* **Optional compliance `Interop`:** Exports CycloneDX SBOMs during release promotion without coupling Sharbh's runtime to OWASP crates.
* **Stronger provenance chain:** Pairs SBOM generation with Sharbh's signed receipts and `cargo-deny` allowlist checks.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Conjunctive **`Apache-2.0 AND MIT`** metadata inconsistencies (`#864`).
* Stale published CLI lockfiles (`#903`) and lag tracking new spec fields (`#909`, `#917`).
* Visibility blind spots for non-Cargo native C dependencies.

---

## Primary Sources

* [CycloneDX/cyclonedx-rust-cargo Repository (Apache-2.0)](https://github.com/CycloneDX/cyclonedx-rust-cargo)
* [OWASP CycloneDX Documentation](https://cyclonedx.org/)
* [`cargo-cyclonedx-0.5.10` Release Notes](https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/tag/cargo-cyclonedx-0.5.10)
* [Issue `#917`: Spec compliance tracking](https://github.com/CycloneDX/cyclonedx-rust-cargo/issues/917)
* [Issue `#909`: Optional CycloneDX 1.7 CBOM output](https://github.com/CycloneDX/cyclonedx-rust-cargo/issues/909)

---

## Cross-References

* [cargo-supply-chain Dossier](../cargo-supply-chain/README.md)
* [cargo-deb Dossier](../cargo-deb/README.md)
* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
