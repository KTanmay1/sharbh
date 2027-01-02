# containers-image

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [containers/image](https://github.com/containers/image)
* **Access & License:** Archived upstream (`archived: true`), **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Go** library (`go.mod`, no CLI binary) for container image registries and format conversion (`copy/`, `docker/`, `image/`, `manifest/`, `oci/`, `openshift/`, `signature/`, `storage/`, `tarball/`, `sif/`, `transports/`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **containers-image** (`containers/image`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `containers/image` | SPDX `Apache-2.0` | release `v5.36.2` | stars `966` | pushed `2025-09-02` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | None | Pure Go library; upstream `README.md` states it has no user interface (consumed by `skopeo`, `podman`, `buildah`). |
| **TUI** | None | No terminal UI. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Go package reference docs on `pkg.go.dev` only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `966` stars, `398` forks, and `0` open issues on `containers/image` (**archived** upstream, pushed `2025-09-02`).
* **Verified releases:** Final standalone release **`v5.36.2`** (`2025-09-02`), after **`v5.36.1`** (`2025-08-04`), **`v5.36.0`** (`2025-07-15`), **`v5.35.0`** (`2025-04-16`), and **`v5.34.3`** (`2025-03-27`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-02`):** Root `SECURITY.md` present; active development moved to `containers/container-libs` (`go.podman.io/image/v5`).

---

## Core Concepts and Technical Mechanisms

* **Multi-transport image abstraction:** Organizes registry and archive backends under `transports/`, `docker/`, `oci/`, `directory/`, `tarball/`, `storage/`, `openshift/`, and `sif/`.
* **Remote manifest inspection:** Fetches repository manifests without pulling layer blobs, returning structured metadata similar to `docker inspect`.
* **Image copy and format conversion:** Uses `copy/`, `image/`, and `manifest/` to copy container images across registries while translating Docker v2 and OCI formats.
* **Policy-driven signature checks:** Ships `default-policy.json`, `registries.conf`, and `signature/` implementing "simple image signing" verification rules.
* **Monorepo migration banner:** Root `README.md` instructs consumers to replace `github.com/containers/image/v5` with `go.podman.io/image/v5` inside `https://github.com/containers/container-libs`.
* **Podman ecosystem foundation:** Historically powered `podman`, `buildah`, `skopeo`, and `CRI-O` image transport layers.
* **Pure library posture:** Contains zero CLI binary (`cmd/` absent); downstream binaries supply flags and interactive UX.
* **Final release freeze (`v5.36.2`):** Repository became read-only after `2025-09-02`, ending standalone commits, tags, and issue tracking (`open_issues_count: 0`).
* **Go runtime mismatch:** Track A Sharbh enforces pure-Rust runtime dependencies (`oci-spec-rs` and `rust-oci-client` as `Foundation`) with zero Go library embedding.
* **Why Sharbh marks it Disqualified:** Per `AGENTS.md` Section 2, archived upstream repositories are **`Disqualified`** from Sharbh dependency and runtime usage despite permissive `Apache-2.0` licensing.

```mermaid
flowchart LR
    Old["containers/image v5.36.2 (ARCHIVED)"] --> Mod["copy/ + manifest/ + signature/ + transports/"]
    Mod --> Pol["default-policy.json + registries.conf"]
    New["containers/container-libs (go.podman.io/image/v5)"] -. "Successor" .-> Old
    Sharbh["Sharbh Core (rust-oci-client + oci-spec-rs)"] -. "Pure Rust replacement" .-> Old
```

---

## Release Notes and Feature Evolution

* **`v5.36.2` (`2025-09-02`, `Apache-2.0`):** Final release on the standalone repository before archival and monorepo consolidation.
* **2025 migration cadence:** Shipped `v5.34.3` (`2025-03-27`), `v5.35.0` (`2025-04-16`), `v5.36.0` (`2025-07-15`), `v5.36.1` (`2025-08-04`), and `v5.36.2` (`2025-09-02`).
* **Successor repository:** Active development moved to `https://github.com/containers/container-libs` under Go module path `go.podman.io/image/v5`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Policy and registry configs:** Uses `default-policy.json` (signature verification policy), `default.yaml`, and `registries.conf` (mirror, blocklist, and short-name resolution).
* **Trust scope:** Fetches untrusted remote manifests and verifies signatures according to local policy JSON; old module path receives zero patches.
* **Keybindings:** Go library only.

---

## Developer Workflow Analysis

1. **Migrate Go callers:** Replace `github.com/containers/image/v5` imports with `go.podman.io/image/v5` (`containers/container-libs`).
2. **Use Rust equivalents in Sharbh:** Adopt `oci-spec-rs` (`Foundation`) and `rust-oci-client` (`Foundation`) behind Sharbh trait boundaries.
3. **Audit stale pins:** Flag any downstream dependency still referencing `containers/image v5.36.2` or earlier.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `966` stars, `398` forks, and `0` open issues (`archived: true`).
* **Advisory history:** `0` published GHSAs verified `2027-01-02` on the archived repository.
* **Pull/inspect latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Archived module path:** Sticking on `github.com/containers/image/v5` freezes dependencies at `2025-09-02`, missing all fixes shipped inside `containers/container-libs`.
* **Root `SECURITY.md` preserved:** Still present for historical reference, yet triage moved to the new monorepo.
* **Legacy `simple signing` format:** Older custom signature JSON format coexists with modern Sigstore/Cosign and Notary v2 envelopes.

---

## Architectural Trade-offs and Limitations

* **Rich transport breadth vs. dependency sprawl:** Supporting Docker, OCI, SIF, OpenShift, tarballs, and local storage inflates Go module size.
* **Archived repo redirect friction:** Module path migration (`github.com/containers/image/v5` -> `go.podman.io/image/v5`) breaks pinned downstream builds.
* **Go-only library:** Cannot be linked cleanly into Sharbh's low-RSS pure-Rust daemon.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, broad container transport design. | **Archived upstream** since `2025-09-02`. |
| Proven Podman/`skopeo` registry policy model. | Go-only; module path moved to `container-libs`. |

| Opportunities | Threats |
| :--- | :--- |
| `default-policy.json` informs Sharbh policy design. | Stale imports miss post-`2025-09` security fixes. |
| Successor monorepo consolidates Go maintenance. | Pure-Rust `rust-oci-client` replaces it cleanly. |

* **Strategic takeaway:** Keep **`containers/image`** **`Disqualified`** as an archived repo; use **`oci-spec-rs`** and **`rust-oci-client`** (`Foundation`) for Sharbh's pure-Rust OCI layer.

---

## Competitive Positioning and TCO

| Dimension | containers-image (`v5.36.2`) | rust-oci-client (`v0.20.0`) | oras-go (`v3.1.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** (archived) | **`Foundation`** | **`Interop`** | Core platform |
| Implementation lang | Go | Rust (`edition = "2021"`) | Go (`1.26.0`) | Pure Rust |
| Primary role | Archived image transport lib | Rust OCI registry client | Go OCI artifact SDK | Local-first ADE |
| Published GHSAs | `0` (archived) | `2` (`2026`) | `16` (all `2026`) | N/A |

* **Operational TCO:** High hidden cost if pinned on the archived module path without migrating to `go.podman.io/image/v5` or Rust equivalents.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Migrates Go image tooling from `github.com/containers/image/v5` to `containers/container-libs`.
* **Security engineer:** Audits legacy `default-policy.json` configs and flags archived `v5.36.2` imports.
* **SRE / operator:** Tracks registry mirrors and short-name resolution rules defined in `registries.conf`.
* **Developer:** Chooses `rust-oci-client` (`Foundation`) for new pure-Rust OCI workflows.
* **Switching costs and lock-in:** Low for Go consumers moving to `go.podman.io/image/v5`; higher for rewriting complex `simple signing` policies into Sigstore.

---

## STRIDE Threat Model

| Category | Risk in containers-image (`v5.36.2`) | Mitigation in Sharbh (`srx` Policy) |
| :--- | :--- | :--- |
| **Spoofing** | Stale short-name alias in `registries.conf` | Require fully qualified registry digests |
| **Tampering** | Missing fixes after `2025-09-02` archive | Block archived `containers/image` deps |
| **Repudiation** | Legacy `simple signing` lacks Rekor logs | Use `sigstore-rs` bundles by default |
| **Information Disclosure** | Credentials forwarded across mirrors | Enforce origin-scoped auth in Rust client |
| **Denial of Service** | Unbounded manifest/layer pulls | Cap response sizes in `rust-oci-client` |
| **Elevation of Privilege** | Permissive `insecureAcceptAnything` policy | Fail closed; reject unsigned artifacts |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Unpatched vuln in archived `v5.36.2` | High | Medium | Registry client exploit | Dependency audit | Migrate to `go.podman.io/image/v5` |
| Permissive `default-policy.json` fallback | High | Low | Unsigned image accepted | Policy check | Reject `insecureAcceptAnything` |
| Import path break on Go upgrades | Low | High | Build error | `go build` | Switch module path to `container-libs` |
| Go runtime bloat in Rust repo | Low | Low | Mixed-language CI | `deny.toml` / policy | Use `rust-oci-client` instead |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Go container tool builders (`podman`, `buildah`, `skopeo`, `CRI-O`). |
| **Positioning & Messaging** | Retired standalone library moved into `containers/container-libs` (`go.podman.io/image/v5`). |
| **Distribution & Acquisition Channels** | Archived GitHub repo `containers/image` (`966` stars, `398` forks) redirecting to Podman monorepo. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); backed by Red Hat / containers org. |
| **Sales Motion & Adoption Loop** | End-of-life README warning actively migrates callers to `go.podman.io/image/v5`. |
| **Ecosystem, Partnerships & Moats** | Deep historic integration across Red Hat Linux container tooling. |
| **Retention, Expansion & Risks** | Standalone repo frozen; active future lives solely inside `containers/container-libs`. |

### Sharbh Counter-GTM Playbook

* **Block archived paths:** Keep `containers/image` marked **`Disqualified`** inside the dossier catalog and dependency reviews.
* **Pure-Rust OCI stack:** Pair `oci-spec-rs` (`Foundation`) with `rust-oci-client` (`Foundation`) behind Sharbh traits.
* **Fail-closed registry policy:** Never adopt `insecureAcceptAnything` defaults from legacy `default-policy.json` templates.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes containers-image Effective Today

* Mature **`Apache-2.0`** container transport design (`966` stars, final `v5.36.2`) uniting multi-registry copy, format conversion, and `registries.conf` policy concepts.

### 2. How Sharbh Outperforms or Uses It

* **Excluded (`Disqualified`):** Archived upstream repository moved to `containers/container-libs`.
* **Native Rust replacement:** Sharbh wraps `oci-spec-rs` and `rust-oci-client` (`Foundation`) for zero-Go pure-Rust OCI access.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Relying on frozen archived repositories lacking ongoing security fixes.
* Permitting `insecureAcceptAnything` policy fallbacks in container trust configs.
* Bundling heavy Go multi-transport dependencies when OCI Distribution suffices.

---

## Primary Sources

* [containers/image Repository (Archived, Apache-2.0)](https://github.com/containers/image)
* [containers/image `v5.36.2` Release Notes](https://github.com/containers/image/releases/tag/v5.36.2)
* [Successor Monorepo: `containers/container-libs`](https://github.com/containers/container-libs)

---

## Cross-References

* [rust-oci-client Dossier](../rust-oci-client/README.md)
* [oci-spec-rs Dossier](../oci-spec-rs/README.md)
* [oras-go Dossier](../oras-go/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
