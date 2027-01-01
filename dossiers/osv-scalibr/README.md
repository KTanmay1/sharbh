# OSV-SCALIBR

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [google/osv-scalibr](https://github.com/google/osv-scalibr) ([OSV-SCALIBR Launch Post](https://security.googleblog.com/2025/01/osv-scalibr-library-for-software.html))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Go** (`1.27.1`) extensible software inventory and SBOM extraction library (`CycloneDX`, `containerd/v2`, `buildkit`, `go-diskfs`, `deps.dev`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **OSV-SCALIBR** (`google/osv-scalibr`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `google/osv-scalibr` | SPDX `Apache-2.0` | release `v0.5.4` | stars `674` | pushed `2026-12-31` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `scalibr` CLI and Go library APIs for filesystem, repo, and container inventory scans. |
| **TUI** | Partial | Pulls `charmbracelet/bubbletea v1.3.10`, `bubbles v0.21.0`, and `lipgloss v1.1.0` for interactive components. |
| **Desktop GUI** | None | No bundled desktop shell. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `674` stars, `274` forks, `408` open issues, and `100` open PRs on `google/osv-scalibr` (`main` branch, HEAD `51620443f6` committed and pushed `2026-12-31`).
* **Verified releases:** Latest **`v0.5.4`** (`2026-11-26`), after `v0.5.3` (`2026-09-22`), `v0.5.2` (`2026-08-10`), and `0.5.1` (`2026-07-27`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories (note `0.5.1` fixed panic/DoS and path traversal bugs); **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Modular plugin architecture (`extractor/`, `detector/`, `enricher/`, `annotator/`, `PluginConfig`):** Separates package extraction, vulnerability detection, metadata enrichment, and result annotation behind uniform Go plugin interfaces.
* **Wide ecosystem extractors (`v0.5.4`, `v0.5.3`, `v0.5.2`):** Covers `build.zig.zon`, nested DPKG, R packages, Python `setup.cfg`/`pyproject.toml`/`.whl`, FreeBSD, Go vendor modules, `cargolock` line numbers, Maven POM, and `package.json`.
* **Container & disk-image inspection (`containerd/v2 v2.4.2`, `moby/buildkit v0.33.1`, `go-containerregistry v0.21.7`, `go-diskfs v1.9.4`, `go-ext4-filesystem`, `go-rpmdb`):** Scans live rootfs, OCI images, tarballs, and raw ext4/exFAT disk images offline.
* **SBOM & PURL output (`CycloneDX/cyclonedx-go v0.12.0`, `purl/`, `converter/`):** Emits CycloneDX and SPDX inventories with canonical Package URLs.
* **Offline dependency graphs (`v0.5.3`, `guidedremediation/`, `deps.dev/api/v3`):** Resolves direct/transitive dependency graphs and guided remediation plans against `deps.dev` or offline manifests.
* **Secret/artifact scanning (`veles/`, `semantic/`, `binary/`):** Extends inventory extraction with dedicated secret-finding (`veles/`) and binary analysis modules.
* **Reliability & traversal fixes (`v0.5.4` OOM fixes, `0.5.1` panic/DoS & path traversal fixes):** Hardens scanning pipelines against hostile container images and malformed lockfiles (`scalibr_traversal_e2e_test.go`).
* **Git and database inspection (`go-git/v5 v5.19.3`, `go-sql-driver/mysql`, `lib/pq`, `go-mssqldb`):** Includes repository and DB-backed extractors, expanding total Go dependency breadth sharply.
* **High contributor velocity (`274` forks, `408` open issues, `100` open PRs):** Rapid expansion across languages drives frequent minor releases.
* **Missing disclosure doc note:** Lacks a root `SECURITY.md` file inside `google/osv-scalibr`, though backed by Google OSS security teams.
* **Why Sharbh uses it as Interop:** Sharbh checks `Cargo.lock` natively with pure-Rust **`rustsec`** (`Foundation`); **`OSV-SCALIBR`** serves strictly as an optional external Go polyglot SBOM **`Interop`** scanner.

```mermaid
flowchart LR
    Input["Repo / OCI Image / Disk Image"] --> Ext["extractor/ + detector/ (v0.5.4)"]
    Ext --> Enrich["enricher/ + annotator/ + deps.dev"]
    Enrich --> Out["CycloneDX / SPDX / PURL / Guided Remediation"]
    Out --> Gate["Polyglot CI SBOM Gate"]
    Sharbh["Sharbh / srx-verify (Polyglot Interop)"] --> Out
```

---

## Release Notes and Feature Evolution

* **`v0.5.4` (`2026-11-26`, `main` `51620443f6` `2026-12-31`, `674` stars, `Apache-2.0`):** Fixed OOM issues and added extractors for `build.zig.zon`, nested DPKG, R packages, Python `setup.cfg`, FreeBSD, and browser extensions.
* **Rapid 2026 cadence:** Followed `v0.5.3` (`2026-09-22`, direct deps + offline graphs), `v0.5.2` (`2026-08-10`, `pyproject.toml`, Go vendor, `cargolock` lines), and `0.5.1` (`2026-07-27`, panic/DoS and path traversal fixes).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Go `ScanConfig` / `PluginConfig` APIs, CLI plugin enable/disable flags, and `run_scalibr_on_image.sh` wrapper examples.
* **Trust scope:** Parses untrusted disk images, archives, RPM/DPKG DBs, and repository files; run strictly inside isolated read-only CI containers (`0.5.1` fixed traversal/DoS bugs).
* **Keybindings:** Interactive TUI controls only apply to `bubbletea`-based frontends.

---

## Developer Workflow Analysis

1. **Pin latest patched release:** Use `>= v0.5.4` for OOM, panic/DoS, and path-traversal fixes (`0.5.1`–`v0.5.4`).
2. **Scope extractors tightly:** Enable only needed plugins rather than scanning every DB/filesystem extractor by default.
3. **Keep core Rust native:** Use pure-Rust `rustsec` / `cargo-deny` for Sharbh's own `Cargo.lock` and invoke `osv-scalibr` only for polyglot OCI/disk images.
4. **Export standard SBOMs:** Emit CycloneDX or SPDX artifacts into signed CI provenance records.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `674` stars, `274` forks, `408` open issues, and `100` open PRs on `google/osv-scalibr` (`Apache-2.0`).
* **Scan wall time & peak RAM:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Go scanner CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero formal GHSAs published; release notes explicitly document panic/DoS and path-traversal fixes in `0.5.1` and OOM fixes in `v0.5.4`.
* **Missing root `SECURITY.md`:** Lacks a root `SECURITY.md` disclosure file inside `google/osv-scalibr`.
* **Massive Go dependency footprint:** Pulling `containerd/v2`, `buildkit`, `go-git/v5`, `go-diskfs`, `mysql`, `pq`, and `mssql` drivers greatly enlarges scanner attack surface.
* **High churn & backlog:** `408` open issues and `100` open PRs reflect fast-moving extractor growth.

---

## Architectural Trade-offs and Limitations

* **All-in-one polyglot inventory vs. minimal Rust `rustsec`:** Covers OS packages, raw disk images, and 15+ languages, yet carries a massive Go runtime/dependency graph.
* **External `deps.dev` enrichment vs. offline air-gap:** Guided remediation shines online, while offline modes stay limited to static manifest graphs.
* **Pre-1.0 API velocity (`0.5.x`):** Frequent config refactors (like `PluginConfig` in `0.5.1`) require pinned versions.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, Google OSS, `0` GHSAs. | Huge Go dep graph (`buildkit`, DB drivers). |
| Broad OCI/ext4/polyglot extractors, `v0.5.4`. | `408` issues, `0.5.x` churn, no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Unified SBOM backend for polyglot images. | OOM/traversal bugs in untrusted image parsers. |
| Line-number attribution in `cargolock`. | Overlap with `syft`, `trivy`, and `osv-scanner`. |

* **Strategic takeaway:** Keep **`OSV-SCALIBR`** strictly as an optional external Go polyglot SBOM **`Interop`** scanner; Sharbh core stays on pure-Rust **`rustsec`** (`Foundation`).

---

## Competitive Positioning and TCO

| Dimension | OSV-SCALIBR (`v0.5.4`) | sigstore-go (`v1.4.2`) | capslock (`v0.3.4`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`BSD-3-Clause`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.27.1`) | Go (`1.27.3`) | Go (`1.26.0`) | Pure Rust |
| Primary role | Polyglot SBOM extractor | Go Sigstore verifier | Go capability analyzer | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** license; consolidates fragmented OS/language SBOM extraction scripts into one library.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Extracts CycloneDX/SPDX inventories from mixed container images, repos, and VM disks in one pass.
* **SRE / operator:** Tracks exact lockfile line numbers and offline dependency graphs during incident triage.
* **Developer:** Diagnoses indirect vulnerable dependencies with `guidedremediation/` output.
* **Switching costs and lock-in:** Low — emits open CycloneDX, SPDX, and PURL formats; migration friction stays small across SBOM tools, and churn triggers include OOM crashes on huge images or `0.5.x` Go API refactors.

---

## STRIDE Threat Model

| Category | Risk in OSV-SCALIBR (`v0.5.4`) | Mitigation in Sharbh (`srx` / SBOM Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Forged package metadata inside scanned image | Cross-check digests/signatures with `sigstore-rs` |
| **Tampering** | Path traversal bug in extractor (pre-`0.5.1`) | Pin **`>= v0.5.4`** inside read-only sandbox |
| **Repudiation** | Unversioned SBOM scan loses provenance | Record `v0.5.4` version + image digest in CI |
| **Information Disclosure** | `veles/` findings leak raw secrets to CI logs | Redact secret matches before uploading reports |
| **Denial of Service** | Crafted archive triggers OOM (pre-`v0.5.4`) | Run with strict RAM/CPU caps in containers |
| **Elevation of Privilege** | Broad scanner mount grants host write access | Mount scan targets strictly read-only |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| OOM on huge container image | Medium | Medium | Crashed SBOM CI step | Exit code / OOM kill | Pin **`>= v0.5.4`** and scope plugins |
| Path traversal in older extractor | High | Low | Host read/escape | Advisory / version gate | Upgrade past `0.5.1` to **`v0.5.4+`** |
| Pre-1.0 Go API break | Low | Medium | Build failure in wrapper | `go build` error | Pin exact module release tag |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Monitor Google Security Blog / GitHub |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Security engineering teams, container scanners, and Google OSV ecosystem integrators. |
| **Positioning & Messaging** | Extensible Go library unifying software inventory, vulnerability detection, and remediation. |
| **Distribution & Acquisition Channels** | Distributed via `google/osv-scalibr` (`674` stars, `274` forks), pkg.go.dev, and Google Security Blog. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); backed by Google OSS security engineers. |
| **Sales Motion & Adoption Loop** | Powers `osv-scanner` under the hood, pulling rapid third-party extractor contributions. |
| **Ecosystem, Partnerships & Moats** | Deep `deps.dev`, OSV, and `CycloneDX`/`SPDX` alignment with massive extractor breadth. |
| **Retention, Expansion & Risks** | Strong strategic momentum; dependency sprawl demands continuous hardening (`v0.5.4`). |

### Sharbh Counter-GTM Playbook

* **Rust-first lockfile audits:** Keep Sharbh `Cargo.lock` scanning pure Rust (`rustsec` `Foundation` + `cargo-deny`).
* **Read-only polyglot lane:** Invoke `osv-scalibr >= v0.5.4` strictly inside memory-capped read-only containers for external images.
* **Redact findings:** Filter any `veles/` secret hits before emitting CI artifacts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes OSV-SCALIBR Effective Today

* Rapidly growing **`Apache-2.0`** Google OSS inventory library (`674` stars, `274` forks, `v0.5.4`) on Go `1.27.1`, offering modular `extractor/`/`detector/`/`enricher/` plugins, `CycloneDX`/`SPDX`/`PURL`, offline dep graphs (`v0.5.3`), `cargolock` line numbers (`v0.5.2`), and OOM/traversal hardening (`0.5.1`–`v0.5.4`).

### 2. How Sharbh Outperforms or Uses It

* **Optional polyglot SBOM `Interop`:** Audits external container and disk images without importing Go `buildkit`/DB dependencies into Sharbh.
* **Pure-Rust primary core:** Relies on `rustsec` (`Foundation`) and `cargo-deny` for Sharbh's own workspace graph.
* **Hardened runner posture:** Pins `>= v0.5.4` under read-only mounts and memory caps.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Dragging dozens of database, Git, and container Go drivers into routine local ADE binaries.
* Running unpinned archive extractors without memory limits and read-only mount guards.
* Missing root `SECURITY.md` disclosure file in widely embedded security-scanning libraries.

---

## Primary Sources

* [google/osv-scalibr Repository (Apache-2.0)](https://github.com/google/osv-scalibr)
* [OSV-SCALIBR `v0.5.4` Release Notes](https://github.com/google/osv-scalibr/releases/tag/v0.5.4)
* [Google Security Blog Launch Post](https://security.googleblog.com/2025/01/osv-scalibr-library-for-software.html)

---

## Cross-References

* [Capslock Dossier](../capslock/README.md)
* [RustSec / cargo-audit Dossier](../rustsec-cargo-audit/README.md)
* [umoci Dossier](../umoci/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
