# oci-spec-rs

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [youki-dev/oci-spec-rs](https://github.com/youki-dev/oci-spec-rs) | [crates.io/crates/oci-spec](https://crates.io/crates/oci-spec)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2021"`, crate `oci-spec`) typing OCI Distribution, Image, and Runtime specs (`serde`, `serde_json`, `thiserror 2.0.0`, `derive_builder 0.20.0`, `getset 0.1.3`, `strum 0.28.0`, `regex`, `const_format`)
* **Sharbh Verdict:** **Foundation**
* **Source Entry:** **oci-spec-rs** (`youki-dev/oci-spec-rs`; transferred from `containers/oci-spec-rs`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `youki-dev/oci-spec-rs` | SPDX `Apache-2.0` | release `v0.10.0` | stars `301` | pushed `2026-12-28` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | None | Pure library crate (`oci-spec`) with no CLI binary. |
| **TUI** | None | No terminal UI. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | Rustdoc API documentation on docs.rs only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `301` stars, `78` forks, and `23` open issues on `youki-dev/oci-spec-rs` (`main` branch, pushed `2026-12-28`; transferred from `containers/oci-spec-rs`).
* **Verified releases:** Latest **`v0.10.0`** (`2026-05-27`), after **`v0.9.0`** (`2026-02-18`), **`v0.8.4`** (`2025-12-17`), **`v0.8.3`** (`2025-10-06`), and **`v0.8.2`** (`2025-08-12`).
* **Live Security Advisories (`0` published GHSAs, verified `2027-01-01`):** Ships root `SECURITY.md` and `SECURITY_CONTACTS` (note: `SECURITY.md` link text says `cncf-oci-spec-rs-security@lists.cncf.io` while the `mailto:` target routes to `cncf-crio-security@lists.cncf.io` under a `TODO` comment).

---

## Core Concepts and Technical Mechanisms

* **Three OCI spec modules (`src/`):** Exports `distribution`, `image`, and `runtime` alongside `error.rs` and `lib.rs`, matching the three Open Container Initiative specifications.
* **Granular Cargo features:** Enables `default = ["distribution", "image", "runtime"]` plus optional `proptests` (`quickcheck 1.0.3`); Sharbh disables unused features per crate.
* **Builder and accessor ergonomics:** Generates typed builders (`derive_builder 0.20.0`), getters (`getset 0.1.3`), and enum strings (`strum 0.28.0`) over `serde_json` models.
* **Permissive dependency tree:** Matches Sharbh's license allowlist (`Apache-2.0` core; zero copyleft crates).
* **Open `youki-dev` governance:** Ships `GOVERNANCE.md`, `MAINTAINERS.md`, `OWNERS`, `OWNERS_ALIASES`, `CODE_OF_CONDUCT.md`, and `CONTRIBUTING.md`.
* **Why Sharbh uses it as Foundation:** Sharbh wraps `oci-spec` behind a first-party Sharbh trait to parse OCI runtime bundles, image manifests, and distribution descriptors in pure Rust without duplicating upstream spec boilerplate.

```mermaid
flowchart LR
    Trait["Sharbh OCI Spec Trait (Foundation Wrapper)"] --> Oci["oci-spec v0.10.0 (Apache-2.0)"]
    Oci --> Dist["src/distribution"]
    Oci --> Img["src/image"]
    Oci --> Run["src/runtime"]
    Oci --> Serde["serde + serde_json + thiserror 2"]
```

---

## Release Notes and Feature Evolution

* **`v0.10.0` (`2026-05-27`, `Apache-2.0`):** Latest minor release breaking previous spec model types cleanly across downstream crates like `youki`.
* **`v0.9.0` (`2026-02-18`) and `v0.8.4` (`2025-12-17`):** Incremental OCI spec alignment and dependency updates (`thiserror 2.0.0`, `strum 0.28.0`).
* **Upcoming spec cleanup:** Open issues `#376` (`2026-12-31`, remove or update `ArtifactManifest`) and `#377` (`2026-12-31`, zero-copy or lazy evaluation) signal active spec maintenance.

---

## Application Settings, Keybindings, and Configuration Schema

* **Feature flags:** Select only required modules in `Cargo.toml` (`default-features = false, features = ["image", "distribution"]` or `["runtime"]`).
* **Trust scope:** Pure schema deserialization crate; performs zero network I/O and zero filesystem mutation on its own.
* **Keybindings:** Library crate only.

---

## Developer Workflow Analysis

1. **Disable default features:** Import `oci-spec` with only the needed specification modules (`image`, `distribution`, or `runtime`).
2. **Wrap behind a Sharbh trait:** Keep `oci_spec::*` types confined behind a first-party adapter crate so `v0.10` -> `v0.11` upgrades touch one boundary.
3. **Validate parsed sizes and limits:** Bound input JSON bytes before calling `serde_json` deserialization to prevent memory amplification.
4. **Track upstream deprecations:** Monitor `ArtifactManifest` updates (`#376`) and zero-copy proposals (`#377`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `301` stars, `78` forks, and `23` open issues on `youki-dev/oci-spec-rs` (`Apache-2.0`).
* **Advisory history:** `0` published GHSAs verified on `2027-01-01`.
* **Deserialization latency & allocations:** `Unmeasured` inside the Sharbh benchmark harness (`#377` notes eager allocation overhead).

---

## Security Posture, CVEs, and User Pain Points

* **Zero published GHSAs:** Clean advisory history verified `2027-01-01`.
* **Broken `SECURITY.md` mailto mismatch:** Root `SECURITY.md` contains a `TODO` comment where display text `cncf-oci-spec-rs-security@lists.cncf.io` links to `mailto:cncf-crio-security@lists.cncf.io`.
* **Eager allocation trade-off (`#377`, open `2026-12-31`):** Current structs allocate eagerly instead of supporting zero-copy or lazy evaluation on large manifests.
* **Stale `ArtifactManifest` type (`#376`, open `2026-12-31`):** Tracks removal or update to match current OCI specs.

---

## Architectural Trade-offs and Limitations

* **Complete typed builders vs. compile time:** `derive_builder`, `getset`, `strum`, and `regex` increase macro compile overhead for simple descriptor reads.
* **Eager `serde_json` ownership:** Owns `String` and `Vec` fields (`#377`) rather than borrowing slices from input buffers.
* **Pre-1.0 SemVer churn:** `v0.8` -> `v0.9` -> `v0.10` shipped within six months, reinforcing Sharbh's trait-wrapper rule.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, pure Rust, zero GHSAs. | Eager allocations (`#377`); pre-1.0 SemVer churn. |
| Covers all three OCI specs with feature gates. | `SECURITY.md` `mailto:` points to wrong list. |

| Opportunities | Threats |
| :--- | :--- |
| Shared `Foundation` across `srx` container tools. | `ArtifactManifest` drift vs. OCI specs (`#376`). |
| Zero-copy redesign (`#377`) lowers memory use. | `regex` + proc-macro deps slow cold builds. |

* **Strategic takeaway:** Adopt **`oci-spec-rs`** as a **`Foundation`** crate wrapped behind a narrow Sharbh trait, pinning exact minor versions and bounding raw JSON input size.

---

## Competitive Positioning and TCO

| Dimension | oci-spec-rs (`v0.10.0`) | oras-go (`v3.1.0`) | youki (ref) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Foundation`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Go (`1.26.0`) | Rust | Pure Rust |
| Primary role | OCI spec type library | OCI artifact Go SDK | OCI container runtime | Local-first ADE |
| Published GHSAs | `0` | `16` (all `2026`) | Refer to dossier | N/A |

* **Operational TCO:** `$0` permissive license; trait isolation contains pre-1.0 breaking bump effort to one wrapper module.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Serializes and validates OCI image manifests, indexes, and runtime `config.json` files in Rust.
* **Security engineer:** Inspects OCI descriptor digests and Linux namespace configs without unsafe C FFI.
* **SRE / operator:** Audits container runtime specs generated by `youki`-compatible tooling.
* **Developer:** Imports only the `image`, `distribution`, or `runtime` feature needed for a crate.
* **Switching costs and lock-in:** Very low — types map 1:1 to open OCI JSON schemas, and Sharbh's trait wrapper hides crate internals; churn triggers include excessive compile weight or stalled OCI spec alignment.

---

## STRIDE Threat Model

| Category | Risk in oci-spec-rs (`v0.10.0`) | Mitigation in Sharbh (`srx` Wrapper) |
| :--- | :--- | :--- |
| **Spoofing** | Spoofed OCI descriptor mediaType or digest | Validate SHA-256/512 digests externally |
| **Tampering** | Deprecated `ArtifactManifest` confusion (`#376`) | Reject unknown or deprecated manifest schemas |
| **Repudiation** | Missing signature fields inside raw spec | Pair with `sigstore-rs` bundle verification |
| **Information Disclosure** | Wrong `SECURITY.md` disclosure address | Track `youki-dev` advisories directly |
| **Denial of Service** | Unbounded eager JSON parsing (`#377`) | Cap manifest bytes before deserialization |
| **Elevation of Privilege** | Unsafe runtime `config.json` capabilities | Apply fail-closed capability allowlist |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Oversized JSON exhausts memory | Medium | Low | Worker OOM crash | Byte-cap unit test | Reject manifests exceeding size limit |
| Pre-1.0 API break blocks upgrade | Low | High | Wrapper crate compile error | `cargo check` | Update single Sharbh adapter crate |
| `ArtifactManifest` spec mismatch | Medium | Low | Registry push/pull error | Interop test suite | Pin compatible OCI spec schema version |
| Disclosure email misrouted | Low | Low | Delayed security triage | `SECURITY.md` audit | Report via GitHub Private Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust container runtimes (`youki`), image builders, and OCI registry tooling authors. |
| **Positioning & Messaging** | Canonical pure-Rust structs for OCI Runtime, Image, and Distribution specifications. |
| **Distribution & Acquisition Channels** | Distributed via crates.io (`oci-spec`) and `youki-dev/oci-spec-rs` (`301` stars, `78` forks). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); community-maintained under `youki-dev`. |
| **Sales Motion & Adoption Loop** | Adopted directly by `youki` and Rust container libraries via Cargo dependency. |
| **Ecosystem, Partnerships & Moats** | Shared governance with `youki-dev` and standard OCI spec alignment. |
| **Retention, Expansion & Risks** | Steady Rust container ecosystem pull; pre-1.0 churn and eager allocations (`#377`) need care. |

### Sharbh Counter-GTM Playbook

* **Wrapper-isolated `Foundation`:** Confine `oci-spec` behind a first-party Sharbh trait with `default-features = false`.
* **Capped JSON decoding:** Enforce strict byte limits before invoking eager `serde_json` parsers.
* **No `regex` bloat where avoidable:** Monitor cold-build cost and audit transitive dependencies via `cargo deny`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes oci-spec-rs Effective Today

* Clean **`Apache-2.0`** pure-Rust crate (`301` stars, `v0.10.0`, `0` GHSAs) covering all three OCI specs with feature gates and active `youki-dev` maintenance.

### 2. How Sharbh Outperforms or Uses It

* **Wrapped `Foundation` crate:** Provides typed OCI specs behind a narrow Sharbh trait so Sharbh avoids hand-maintaining OCI JSON structs.
* **Bounded parsing & policy:** Adds size caps, digest verification, and fail-closed runtime capability checks at the wrapper boundary.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Unbounded eager deserialization of untrusted registry manifests (`#377`).
* Misconfigured `SECURITY.md` disclosure links pointing to unrelated mailing lists.
* Leaking third-party pre-1.0 builder types directly across Sharbh public crate APIs.

---

## Primary Sources

* [youki-dev/oci-spec-rs Repository (Apache-2.0)](https://github.com/youki-dev/oci-spec-rs)
* [oci-spec on crates.io](https://crates.io/crates/oci-spec)
* [oci-spec-rs `v0.10.0` Release Notes](https://github.com/youki-dev/oci-spec-rs/releases/tag/v0.10.0)
* [Issue `#377`: Zero-copy or lazy data structures](https://github.com/youki-dev/oci-spec-rs/issues/377)
* [Issue `#376`: `ArtifactManifest` type update](https://github.com/youki-dev/oci-spec-rs/issues/376)

---

## Cross-References

* [youki Dossier](../youki/README.md)
* [oras-go Dossier](../oras-go/README.md)
* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
