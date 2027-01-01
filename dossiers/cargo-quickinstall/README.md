# cargo-quickinstall

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [cargo-bins/cargo-quickinstall](https://github.com/cargo-bins/cargo-quickinstall)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`)
* **Language / Stack:** **Rust** (`edition = "2018"`) prebuilt Cargo binary installer (`minisign-verify 0.3.2`, `pico-args 0.5.0`, `tinyjson 2`, `home 0.5.11`, `tempfile 3.27.0`, `guess_host_triple 0.1.5`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-quickinstall** (`cargo-bins/cargo-quickinstall`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `cargo-bins/cargo-quickinstall` | SPDX `Apache-2.0` | release `0.3.58` | stars `326` | pushed `2027-01-01` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `cargo quickinstall` subcommand downloads `minisign`-verified prebuilt crates.io binaries. |
| **TUI** | None | Non-interactive terminal status output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Lightweight stats endpoint only (`stats-server/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `326` stars, `26` forks, `73` open issues, and `3` open PRs on `cargo-bins/cargo-quickinstall` (`main` branch, HEAD `ea12ac349a` committed `2026-12-30`, pushed `2027-01-01`).
* **Verified releases:** CLI crate **`0.3.58`** (`cargo-quickinstall/Cargo.toml`); GitHub Releases operate as a live prebuilt-binary CDN (`zizmor-1.34.0` `2026-12-30`, `zerostack-1.8.8` `2027-01-01`, `uu_tail-0.13.0` `2026-12-31`, `tuilet-0.3.1` `2025-08-03`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Permissive alternative to `cargo-binstall`:** Dual **`Apache-2.0`** and **`MIT`** licensing avoids the `GPL-3.0` copyleft block on `cargo-binstall` (`Disqualified`).
* **Tiny dependency client (`edition = "2018"`):** Ships with minimal crates — `minisign-verify 0.3.2`, `pico-args 0.5.0`, `tinyjson 2`, `home 0.5.11`, `tempfile 3.27.0`, and `guess_host_triple 0.1.5`.
* **Cryptographic artifact verification (`minisign-verify 0.3.2`, `minisign.pub`):** Verifies downloaded prebuilt archives against the bundled `minisign.pub` public key before unpacking.
* **Size-optimized release profile:** Compiles with `opt-level = "z"`, `panic = "abort"`, and `strip = "symbols"` for fast bootstrap downloads.
* **GitHub Releases as binary CDN:** Continuously publishes compiled crate tarballs as individual GitHub Release tags (`zizmor-1.34.0`, `zerostack-1.8.8`, `uu_tail-0.13.0`, `tuilet-0.3.1`).
* **Cross-compilation build infra (`zigbuild-requirements.txt`, `supported-targets`):** Automates multi-target prebuilt Rust binary creation across Linux, macOS, and Windows triples.
* **Build sandboxing directories (`macos-sandbox/`, `sandbox/`):** Contains sandbox profiles intended to isolate third-party crate compilation during CI binary builds.
* **Demand telemetry service (`stats-server/`):** Tracks requested-but-missing crate versions to prioritize automated CI prebuilds.
* **Fallback compile behavior:** Falls back cleanly to `cargo install` when a requested crate version or target triple lacks a signed tarball.
* **Continuous daily release churn (`pushed 2027-01-01`):** High-frequency automated builds keep popular CLI tools available shortly after crates.io publication.
* **Why Sharbh uses it as Interop:** Sharbh builds first-party crates directly from audited source; **`cargo-quickinstall`** serves strictly as an optional permissive CI helper (`Interop`) for installing external Rust tooling rapidly.

```mermaid
flowchart LR
    CLI["cargo quickinstall (0.3.58)"] --> CDN["GitHub Releases Binary CDN"]
    CDN --> Sig["minisign-verify 0.3.2 + minisign.pub"]
    Sig --> Ok["Install Prebuilt Binary"]
    CDN --> Miss["No Prebuilt Target Found"]
    Miss --> Build["Fallback: cargo install (From Source)"]
    Sharbh["Sharbh / srx-ci (Permissive Tooling Interop)"] --> CLI
```

---

## Release Notes and Feature Evolution

* **CLI crate `0.3.58` (`main` `ea12ac349a` `2026-12-30`, pushed `2027-01-01`, `326` stars, `Apache-2.0` / `MIT`):** Minimalist Rust installer with `minisign-verify 0.3.2` and `tempfile 3.27.0`.
* **Live binary CDN tags:** Automated pipeline publishes continuously (`zerostack-1.8.8` `2027-01-01`, `uu_tail-0.13.0` `2026-12-31`, `zizmor-1.34.0` `2026-12-30`, `tuilet-0.3.1` `2025-08-03`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags parsed via `pico-args 0.5.0`, bundled `minisign.pub`, `supported-targets`, and `CARGO_HOME` destination bin directory.
* **Trust scope:** Downloads externally built binaries from GitHub Releases; verify trusted crate names and pin **`cargo-quickinstall >= 0.3.58`** rather than substituting unverified mirrors.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Substitute for `cargo-binstall`:** Select **`Apache-2.0`** / **`MIT`** `cargo-quickinstall` when licensing rules exclude `GPL-3.0` tools.
2. **Trust boundary discipline:** Install only external CI linters or helpers via prebuilt tarballs; compile Sharbh's own shipped binaries deterministically from locked source.
3. **Keep `minisign` verification enabled:** Do not disable signature checks against `minisign.pub` when downloading tarballs.
4. **Watch legacy `edition = "2018"` hygiene:** Monitor upstream PRs (`3` open) and issues (`73` open) for platform triple or archive-format gaps.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `326` stars, `26` forks, `73` open issues, and `3` open PRs on `cargo-bins/cargo-quickinstall` (`Apache-2.0` and `MIT`).
* **Install speedup vs. `cargo install`:** `Unmeasured` inside the Sharbh benchmark harness.
* **Binary size & Idle RSS:** `Unmeasured` (uses `opt-level = "z"`, `panic = "abort"`, `strip = "symbols"`).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; **no root `SECURITY.md`** disclosure file.
* **Single-key trust concentration:** Prebuilt binary integrity depends on protecting the CI signing key matching bundled `minisign.pub` (no multi-party Sigstore/SLSA attestation chain in client).
* **Third-party build risk:** Automated CI compiles arbitrary crates.io packages (mitigated partially by `macos-sandbox/` and `sandbox/` profiles).
* **Issue backlog (`73` open):** Common pain points involve missing target triples, crates requiring system C libraries, and `edition = "2018"` maintenance debt.

---

## Architectural Trade-offs and Limitations

* **Minimal `minisign-verify` client vs. full Sigstore provenance:** Keeps binary tiny (`opt-level = "z"`, `pico-args`, `tinyjson`) without dragging `reqwest`/`rustls` or full Rekor verification.
* **Centralized GitHub Releases CDN vs. upstream author releases:** Avoids scraping arbitrary crate URLs, yet places trust in `cargo-quickinstall`'s build farm rather than crate maintainers' own releases.
* **`Apache-2.0`/`MIT` vs. `cargo-binstall` (`GPL-3.0`):** Permissive licensing enables broad corporate/OSS use, though `cargo-quickinstall` offers fewer discovery strategies.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** and **`MIT`**, `0` GHSAs. | Single `minisign.pub` key; no root `SECURITY.md`. |
| Tiny dep tree (`minisign-verify 0.3.2`), daily CDN. | `edition = "2018"`, `73` open issues, `326` stars. |

| Opportunities | Threats |
| :--- | :--- |
| Permissive drop-in CI accelerator for Rust tools. | Compromised build farm poisons prebuilt tarballs. |
| Sandbox profiles (`macos-sandbox/`, `sandbox/`). | GitHub Releases rate limits or CDN policy shifts. |

* **Strategic takeaway:** Keep **`cargo-quickinstall`** as an optional permissive **`Interop`** CI helper for external Rust CLI tools; build Sharbh's own artifacts strictly from verified locked source.

---

## Competitive Positioning and TCO

| Dimension | cargo-quickinstall (`0.3.58`) | cargo-make (`0.39.0`) | cargo-llvm-lines (`0.4.48`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2018"`) | Rust (`edition = "2021"`) | Rust (`edition = "2021"`) | Pure Rust |
| Primary role | Prebuilt Cargo binary installer | TOML task orchestrator | LLVM IR bloat analyzer | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` (`opt-level = "z"`) | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual-permissive license; trims CI wall-clock time on ephemeral runners that install common Rust CLI utilities.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **CI maintainer:** Installs Rust CLI linters and helpers in seconds without recompiling them on every runner boot.
* **Developer:** Bootstraps external crates.io utilities rapidly on laptops with `minisign`-verified tarballs.
* **Compliance engineer:** Replaces `GPL-3.0` `cargo-binstall` workflows with a dual-permissive **`Apache-2.0`** / **`MIT`** installer.
* **Switching costs and lock-in:** Low — identical output binaries as `cargo install` with automatic fallback to source builds; migration friction is negligible, and churn triggers include missing prebuilt targets or stricter SLSA/Sigstore provenance mandates.

---

## STRIDE Threat Model

| Category | Risk in cargo-quickinstall (`0.3.58`) | Mitigation in Sharbh (`srx` / CI Interop) |
| :--- | :--- | :--- |
| **Spoofing** | Mirror substitutes unsigned binary tarball | Require `minisign-verify 0.3.2` check vs. `minisign.pub` |
| **Tampering** | Compromised build runner alters compiled crate | Use only for non-shipped CI helpers, never release bins |
| **Repudiation** | Missing SLSA/Rekor proof of source commit | Record tool version and SHA-256 in CI logs |
| **Information Disclosure** | `stats-server/` logs requested crate versions | Keep internal private crate names off public lookup |
| **Denial of Service** | GitHub Releases rate-limit blocks download | Fall back cleanly to pinned source `cargo install` |
| **Elevation of Privilege** | Malicious `build.rs` escapes CI builder | Rely on `sandbox/`/`macos-sandbox/` upstream; isolate CI |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Build-farm signing key compromise | Critical | Low | Poisoned prebuilt CLI binaries | Signature / advisory alert | Revoke key; rebuild from locked source |
| Missing target triple tarball | Low | Medium | Slower CI bootstrap | Fallback message | Run standard `cargo install --locked` |
| Private crate name queried externally | Low | Low | Metadata disclosure | CI allowlist check | Restrict to public crates.io tools |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor `cargo-bins` org advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust developers and CI/CD teams needing fast prebuilt crates.io tool installs. |
| **Positioning & Messaging** | Minimalist `minisign`-verified prebuilt Rust binaries with zero GPL dependency. |
| **Distribution & Acquisition Channels** | Distributed via `cargo-bins/cargo-quickinstall` (`326` stars), crates.io (`0.3.58`), and GitHub Releases CDN. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); community-maintained under `cargo-bins`. |
| **Sales Motion & Adoption Loop** | Powers backend fallback binaries for ecosystem installers, driving steady daily downloads. |
| **Ecosystem, Partnerships & Moats** | Live automated `zigbuild` + sandboxed GitHub Releases CDN (`pushed 2027-01-01`). |
| **Retention, Expansion & Risks** | Steady utility demand; single `minisign.pub` key and `edition = "2018"` lag create modernization pressure. |

### Sharbh Counter-GTM Playbook

* **Source-built shipped binaries:** Always compile Sharbh release binaries deterministically from locked source rather than prebuilt third-party farms.
* **Permissive CI helper only:** Keep `cargo-quickinstall` strictly as an optional **`Interop`** tool for external CI linters (`Apache-2.0` / `MIT`).
* **Upgrade provenance bar:** Add Sigstore/SLSA-verified artifact distribution when Sharbh distributes its own prebuilt binaries.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-quickinstall Effective Today

* Lightweight dual-permissive (**`Apache-2.0`** and **`MIT`**) Rust installer (`0.3.58`, `326` stars) pairing `minisign-verify 0.3.2`, `opt-level = "z"`, and a continuously updated GitHub Releases binary CDN (`pushed 2027-01-01`) with automatic `cargo install` fallback.

### 2. How Sharbh Outperforms or Uses It

* **Permissive `Interop` substitute:** Provides a clean non-GPL alternative to `Disqualified` `cargo-binstall` (`GPL-3.0`) for optional external CI tooling.
* **Stronger release trust model:** Sharbh's own binary distribution enforces locked source builds and multi-party provenance rather than a single `minisign.pub` key.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Single-key signing trust (`minisign.pub`) without Rekor/SLSA transparency logs.
* Sending private crate names to external `stats-server/` telemetry endpoints.
* Missing root `SECURITY.md` disclosure documentation and legacy `edition = "2018"` maintenance debt.

---

## Primary Sources

* [cargo-bins/cargo-quickinstall Repository (Apache-2.0 / MIT)](https://github.com/cargo-bins/cargo-quickinstall)
* [cargo-quickinstall `Cargo.toml` (`0.3.58`)](https://github.com/cargo-bins/cargo-quickinstall/blob/main/cargo-quickinstall/Cargo.toml)
* [cargo-quickinstall Releases CDN](https://github.com/cargo-bins/cargo-quickinstall/releases)

---

## Cross-References

* [cargo-make Dossier](../cargo-make/README.md)
* [cargo-llvm-lines Dossier](../cargo-llvm-lines/README.md)
* [cargo-bisect-rustc Dossier](../cargo-bisect-rustc/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)