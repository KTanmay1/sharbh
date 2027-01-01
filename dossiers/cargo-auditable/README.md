# cargo-auditable

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [rust-secure-code/cargo-auditable](https://github.com/rust-secure-code/cargo-auditable)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** 7-crate workspace (`auditable-info`, `auditable-extract`, `auditable-serde`, `cargo-auditable`, `auditable-cyclonedx`, `auditable2cdx`, `resolverver`) embedding compact JSON dependency metadata in compiled binaries
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-auditable** (`rust-secure-code/cargo-auditable`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `rust-secure-code/cargo-auditable` | SPDX `Apache-2.0` | release `v0.7.8` | stars `897` | pushed `2026-11-25` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo-auditable`, `auditable2cdx`, and `rust-audit-info` CLI tools for embedding and extracting binary SBOM data. |
| **TUI** | None | Non-interactive compiler wrapper and JSON/CycloneDX emitter only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `897` stars, `50` forks, `20` open issues, and `3` open PRs on `rust-secure-code/cargo-auditable` (`master` branch, HEAD `74ae287406` committed and pushed `2026-11-25`, `#280` fix PURL qualifiers).
* **Verified releases:** Latest **`v0.7.8`** (`2026-11-25`), after `v0.7.7` (`2026-10-02`), `v0.7.6` (`2026-09-13`), and `v0.7.5` (`2026-05-21`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **7-crate modular Rust workspace:** Splits extraction, schema, serialization, CycloneDX conversion, and CLI across `auditable-info`, `auditable-extract`, `auditable-serde`, `cargo-auditable`, `auditable-cyclonedx`, `auditable2cdx`, and `resolverver`.
* **Embedded binary dependency section:** Injects zlib-compressed dependency-tree JSON directly into compiled ELF, Mach-O, PE, and Wasm binaries (`.dep-v0` section) so scanners inspect artifacts without `Cargo.lock`.
* **Formal JSON Schema (`cargo-auditable.schema.json`):** Documents exact embedded payload format for third-party parsers (`PARSING.md`) such as `trivy`, `syft`, `osv-scanner`, and `cargo-audit bin`.
* **CycloneDX and PURL export (`auditable-cyclonedx`, `auditable2cdx`, `#280`):** Converts embedded binary metadata directly into CycloneDX SBOMs with fixed PURL qualifiers (`v0.7.8`).
* **Zero runtime overhead:** Stores dependency records in a non-loaded linker section so production memory and startup stay unaffected.
* **Drop-in Cargo wrapper (`REPLACING_CARGO.md`):** Invoked as `cargo auditable build --release`, preserving normal `cargo` flags and reproducible artifact pipelines.
* **Cross-platform release automation (`cargo-dist 0.34.0`):** Publishes signed/packaged binaries across 8 targets (`aarch64`/`x86_64` macOS, Linux GNU/musl, Windows MSVC).
* **Rust Secure Code Working Group stewardship:** Maintained alongside `rustsec` / `cargo-audit` for tight vulnerability-scanning interoperability.
* **Clean dual-permissive license:** Ships both `LICENSE-APACHE` and `LICENSE-MIT`, compatible with Sharbh's Cargo allowlist.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `rust-secure-code/cargo-auditable`.
* **Why Sharbh uses it as Interop:** Sharbh ships native release binaries and checks `Cargo.lock` with `rustsec` (`Foundation`); **`cargo-auditable`** serves as an optional CI release-build **`Interop`** wrapper for embedding verifiable SBOM metadata inside `srx` artifacts.

```mermaid
flowchart LR
    Src["Rust Workspace + Cargo.lock"] --> Build["cargo auditable build --release (v0.7.8)"]
    Build --> Bin["ELF / Mach-O / PE / Wasm (.dep-v0)"]
    Bin --> Ext["auditable-extract + auditable2cdx"]
    Ext --> SBOM["CycloneDX / PURL / cargo-audit bin"]
    Sharbh["Sharbh / srx-release (SBOM Interop)"] --> Build
```

---

## Release Notes and Feature Evolution

* **`v0.7.8` (`2026-11-25`, `master` `74ae287406`, `897` stars, `Apache-2.0` / `MIT`):** Fixed PURL qualifiers (`#280`) inside CycloneDX conversion output.
* **Steady 2026 cadence:** Followed `v0.7.7` (`2026-10-02`), `v0.7.6` (`2026-09-13`), and `v0.7.5` (`2026-05-21`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Drop-in `cargo auditable <subcommand>` wrapper, `cargo-auditable.schema.json`, and `REPLACING_CARGO.md` Cargo alias patterns.
* **Trust scope:** Embedded `.dep-v0` data reflects build-time `Cargo.lock` honestly but is unsigned by itself; verify whole binary integrity with Sigstore/attestations.
* **Keybindings:** Non-interactive CLI tools only.

---

## Developer Workflow Analysis

1. **Wrap release builds:** Run `cargo auditable build --release` in CI so shipped `srx` binaries carry self-describing `.dep-v0` metadata.
2. **Export CycloneDX in release pipelines:** Run `auditable2cdx` to publish machine-readable SBOMs alongside signed release binaries.
3. **Keep `cargo-audit` / `rustsec` authoritative:** Cross-check `Cargo.lock` directly with `rustsec` (`Foundation`) before shipping.
4. **Watch binary size impact:** Verify compressed `.dep-v0` section overhead on stripped release artifacts.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `897` stars, `50` forks, `20` open issues, and `3` open PRs on `rust-secure-code/cargo-auditable` (`Apache-2.0` and `MIT`).
* **Build overhead & section size:** `Unmeasured` inside the Sharbh benchmark harness.
* **Target coverage:** `8` prebuilt targets via `cargo-dist 0.34.0`.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Minor PURL formatting churn:** `v0.7.8` (`#280`) fixed PURL qualifiers that could skew downstream vulnerability matching.
* **Unsigned embedded metadata:** `.dep-v0` sections prove nothing without external binary signatures (Sigstore, SLSA, or OS signing).
* **Custom linker compatibility:** Non-standard linker scripts or aggressive `strip` settings can occasionally discard `.dep-v0` unless checked.

---

## Architectural Trade-offs and Limitations

* **Self-describing compiled binaries vs. slight binary growth:** Adds a small non-loaded section to eliminate lost-lockfile blind spots in incident triage.
* **Rust-only scope vs. polyglot `OSV-SCALIBR`:** Excels strictly on Rust `cargo` artifacts; pair with polyglot scanners for mixed container images.
* **Build-time wrapper vs. native `rustc` support:** Requires wrapping `cargo` invocations until upstream Cargo embeds dependency metadata natively.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `0` GHSAs. | Unsigned `.dep-v0` section without external sig. |
| Formal JSON Schema, `auditable2cdx`, 8 targets. | No root `SECURITY.md`; wrapper not native `cargo`. |

| Opportunities | Threats |
| :--- | :--- |
| Self-auditing `srx` release binaries for compliance. | Aggressive `strip` drops `.dep-v0` silently. |
| Native compatibility with `trivy`/`syft`/`osv`. | Future upstream `cargo` built-in SBOM feature. |

* **Strategic takeaway:** Adopt **`cargo-auditable`** strictly as an optional release-CI **`Interop`** wrapper for self-describing `srx` binaries while keeping `rustsec` (`Foundation`) primary for workspace audits.

---

## Competitive Positioning and TCO

| Dimension | cargo-auditable (`v0.7.8`) | osv-scalibr (`v0.5.4`) | cargo-show-asm (`0.2.65`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (7 crates) | Go (`1.27.1`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Embedded Rust binary SBOM | Polyglot SBOM extractor | Assembly/IR inspector | Local-first ADE |
| Idle RAM / footprint | `0` runtime overhead | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual-permissive license; removes external lockfile tracking headaches during production CVE triage.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Release engineer:** Embeds exact crate versions into shipped ELF, Mach-O, PE, and Wasm release binaries automatically.
* **Security engineer:** Scans deployed binaries directly with `cargo-audit bin`, `trivy`, or `syft` without hunting down old `Cargo.lock` files.
* **Compliance auditor:** Extracts CycloneDX SBOMs (`auditable2cdx`) straight from production artifacts.
* **Switching costs and lock-in:** Low — standard zlib-compressed JSON schema (`.dep-v0`) and CycloneDX output; migration friction is tiny (drop the `auditable` wrapper), and churn triggers include aggressive linker stripping or native upstream Cargo SBOM support.

---

## STRIDE Threat Model

| Category | Risk in cargo-auditable (`v0.7.8`) | Mitigation in Sharbh (`srx` / Release CI) |
| :--- | :--- | :--- |
| **Spoofing** | Forged `.dep-v0` section inside untrusted binary | Sign release binaries with SSH/Sigstore |
| **Tampering** | Linker/strip pass removes `.dep-v0` silently | Verify `.dep-v0` exists post-build in CI |
| **Repudiation** | Wrong PURL qualifier masks CVE match (`#280`) | Pin **`>= v0.7.8`** for fixed PURLs |
| **Information Disclosure** | Embedded crate names reveal internal deps | Strip or skip on private unpublished builds |
| **Denial of Service** | Crafted compressed `.dep-v0` exhausts scanner RAM | Keep extraction byte caps in CI scanners |
| **Elevation of Privilege** | Wrapper invokes arbitrary build scripts | Same trust boundary as `cargo build` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `strip` removes `.dep-v0` section | Medium | Medium | Blind binary SBOM | Post-build `rust-audit-info` check | Adjust strip flags or re-run build |
| Malformed PURL misses CVE match | Medium | Low | Incomplete audit | **`>= v0.7.8`** version pin | Upgrade to `v0.7.8+` |
| Private internal crate name exposed | Low | Low | Metadata leak | Release review gate | Disable only for confidential internal bins |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor `rust-secure-code` org |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust security teams, distro packagers, and compliance-focused binary distributors. |
| **Positioning & Messaging** | Zero-runtime-cost embedded dependency metadata for every compiled Rust binary. |
| **Distribution & Acquisition Channels** | Distributed via `rust-secure-code/cargo-auditable` (`897` stars), crates.io (`v0.7.8`), and `cargo-dist` installers. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); backed by Rust Secure Code WG. |
| **Sales Motion & Adoption Loop** | Adopted natively by `trivy`, `syft`, `osv-scanner`, and `cargo-audit bin`, creating strong scanner demand. |
| **Ecosystem, Partnerships & Moats** | De-facto standard `.dep-v0` specification (`cargo-auditable.schema.json`, `PARSING.md`). |
| **Retention, Expansion & Risks** | Steady Rust adoption; future native `cargo` SBOM generation could subsume wrapper UX. |

### Sharbh Counter-GTM Playbook

* **Verify `.dep-v0` post-build:** Pair `cargo auditable build` with a post-link assertion inside release CI so stripped artifacts never drop metadata silently.
* **Sign the whole artifact:** Wrap binaries in SSH/Sigstore attestations rather than trusting raw `.dep-v0` JSON alone.
* **Keep core lean:** Invoke `cargo-auditable` as external CI **`Interop`**, never as a runtime dependency inside `srxd`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-auditable Effective Today

* Clean 7-crate dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust workspace (`897` stars, `v0.7.8`, `0` GHSAs) defining the de-facto `.dep-v0` binary SBOM format with `auditable2cdx`, fixed PURL qualifiers (`#280`), and 8-target `cargo-dist 0.34.0` packaging.

### 2. How Sharbh Outperforms or Uses It

* **Optional release-CI `Interop`:** Embeds zero-overhead dependency trees inside shipped `srx` artifacts for downstream `trivy`, `syft`, and `cargo-audit bin` inspection.
* **Defense-in-depth verification:** Pairs `.dep-v0` with locked `Cargo.lock` `rustsec` scans and cryptographic artifact signatures.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Treating unsigned embedded metadata as tamper-proof provenance without external signatures.
* Allowing aggressive strip passes to drop SBOM sections without CI assertions.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [rust-secure-code/cargo-auditable Repository (Apache-2.0 / MIT)](https://github.com/rust-secure-code/cargo-auditable)
* [cargo-auditable `v0.7.8` Release Notes](https://github.com/rust-secure-code/cargo-auditable/releases/tag/v0.7.8)
* [cargo-auditable JSON Schema](https://github.com/rust-secure-code/cargo-auditable/blob/master/cargo-auditable.schema.json)

---

## Cross-References

* [OSV-SCALIBR Dossier](../osv-scalibr/README.md)
* [RustSec / cargo-audit Dossier](../rustsec-cargo-audit/README.md)
* [cargo-quickinstall Dossier](../cargo-quickinstall/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)