# rust-oci-client

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [oras-project/rust-oci-client](https://github.com/oras-project/rust-oci-client) | [docs.rs/oci-client](https://docs.rs/oci-client)
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`, ships `deny.toml`, `CODEOWNERS`, `OWNERS.md`)
* **Language / Stack:** **Rust** (`edition = "2021"`, crate `oci-client`) async/blocking OCI registry client (`reqwest`, `rustls`, `rustls-tls-no-provider`, `hickory-dns`, `blocking`)
* **Sharbh Verdict:** **Foundation**
* **Source Entry:** **rust-oci-client** (`oras-project/rust-oci-client`; transferred from `krustlet/oci-distribution`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `oras-project/rust-oci-client` | SPDX `Apache-2.0` | release `v0.20.0` | stars `194` | pushed `2027-01-01` | verified `2027-01-02` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | None | Pure Rust library crate (`oci-client`) with runnable examples (`examples/`). |
| **TUI** | None | No terminal UI. |
| **Desktop GUI** | None | No desktop interface. |
| **IDE** | None | No IDE extension. |
| **Web** | None | API documentation on `docs.rs/oci-client` only. |
| **Mobile** | None | No mobile application. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `194` stars, `103` forks, and `36` open issues on `oras-project/rust-oci-client` (`main` branch, pushed `2027-01-01`; transferred from `krustlet/oci-distribution`).
* **Verified releases:** Latest **`v0.20.0`** (`2026-12-18`), after **`v0.19.0`** (`2026-12-16`), **`v0.18.0`** (`2026-09-28`), **`v0.17.0`** (`2026-05-19`), and **`v0.16.1`** (`2026-03-05`).
* **Live Security Advisories (`2` published 2026 GHSAs, verified `2027-01-02`):** `GHSA-wxwj-qhpm-8xw3` (medium, `2026-12-16`) and `GHSA-64r3-4m74-j6r5` (**high**, `2026-09-18`); no root `SECURITY.md` present.

---

## Core Concepts and Technical Mechanisms

* **Pure-Rust OCI registry client:** Implements OCI Distribution image/artifact push, pull, manifest fetch, and blob upload inside crate `oci-client` (`edition = "2021"`).
* **CNCF ORAS governance:** Maintained under `oras-project` with `CODEOWNERS`, `OWNERS.md`, `CONTRIBUTING.md`, and `deny.toml` license checks.
* **Configurable TLS features:** Ships `default = ["rustls-tls", "test-registry"]`, plus `rustls-tls-no-provider` (explicit `CryptoProvider`), and `native-tls`.
* **Zero duplicate crypto provider:** Sharbh enables `default-features = false, features = ["rustls-tls-no-provider"]` to reuse a single workspace `rustls` provider cleanly.
* **Optional blocking wrapper (`blocking`):** Enables `oci_client::blocking`, running the async `Client` on a dedicated background `tokio` thread.
* **Optional DNS feature (`hickory-dns`):** Delegates DNS resolution to `reqwest/hickory-dns`; open `#331` requests injectable `ClientConfig::dns_resolver`.
* **Auth token-server vulnerability (`GHSA-wxwj-qhpm-8xw3`):** Medium (`2026-12-16`) — older versions sent registry passwords to any token server named by a registry, including over plain HTTP.
* **Blob upload credential leak (`GHSA-64r3-4m74-j6r5`):** High (`2026-09-18`) — unvalidated `Location` redirect headers forwarded registry credentials to arbitrary hosts.
* **Minimum safe version pin:** Sharbh pins **`>= v0.20.0`** (`2026-12-18`) and avoids `test-registry` in production builds.
* **Why Sharbh uses it as Foundation:** Sharbh wraps `oci-client` behind a first-party Sharbh trait to fetch and push signed OCI artifacts in pure Rust without linking Go binaries or `oras-go`.

```mermaid
flowchart LR
    Trait["Sharbh OCI Registry Trait (Foundation Wrapper)"] --> Cli["oci-client v0.20.0 (Apache-2.0)"]
    Cli --> Tls["rustls-tls-no-provider"]
    Cli --> Auth["Origin-Validated Auth + Location Check"]
    Auth --> Reg["OCI Registry (HTTPS)"]
    Cli -. "Optional" .-> Blk["oci_client::blocking"]
```

---

## Release Notes and Feature Evolution

* **`v0.20.0` (`2026-12-18`, `Apache-2.0`):** Latest minor release shipping immediately after `v0.19.0` (`2026-12-16`, paired with `GHSA-wxwj-qhpm-8xw3`).
* **2026 security-driven cadence:** Shipped `v0.16.1` (`2026-03-05`), `v0.17.0` (`2026-05-19`), `v0.18.0` (`2026-09-28`, after `GHSA-64r3-4m74-j6r5`), `v0.19.0` (`2026-12-16`), and `v0.20.0` (`2026-12-18`).
* **DNS resolver extensibility (`#331`):** Open issue (`2026-11-19`) proposes `ClientConfig::dns_resolver` for custom resolution policies.

---

## Application Settings, Keybindings, and Configuration Schema

* **Cargo features:** `rustls-tls` (default), `rustls-tls-no-provider`, `native-tls`, `hickory-dns`, `blocking`, and `test-registry` (default — disable in production).
* **Trust scope:** Handles registry credentials, bearer token exchanges, and blob upload redirects; never allow plain HTTP token endpoints (`GHSA-wxwj-qhpm-8xw3`).
* **Keybindings:** Library crate only.

---

## Developer Workflow Analysis

1. **Disable default features:** Import `oci-client >= 0.20.0` with `default-features = false, features = ["rustls-tls-no-provider"]`.
2. **Wrap behind a Sharbh trait:** Isolate `oci_client` types behind a single Sharbh adapter crate to absorb pre-1.0 minor bumps.
3. **Restrict credential origin:** Require HTTPS-only auth endpoints and validate redirect origins inside Sharbh integration tests.
4. **Verify signatures separately:** Pass downloaded digests to `sigstore-rs` (`Foundation`) before trusting artifact contents.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `194` stars, `103` forks, and `36` open issues on `oras-project/rust-oci-client` (`Apache-2.0`).
* **Advisory history:** `2` published GHSAs (`1` high, `1` medium, both in `2026`).
* **Pull/push throughput & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **Plain-HTTP token credential leak (`GHSA-wxwj-qhpm-8xw3`, medium, `2026-12-16`):** Sent registry passwords to any token server named by the registry, including over unencrypted HTTP.
* **Upload `Location` credential leak (`GHSA-64r3-4m74-j6r5`, high, `2026-09-18`):** Forwarded registry credentials via unvalidated `Location` headers during blob uploads.
* **Default `test-registry` feature:** Enabled inside `[features] default`, requiring `default-features = false` in clean production dependency graphs.
* **Missing root `SECURITY.md`:** Surprising gap given two credential-leak advisories in `2026` and active ORAS governance.

---

## Architectural Trade-offs and Limitations

* **Pre-1.0 breaking churn:** Five minor releases inside `2026` (`v0.16` -> `v0.20`) demand wrapper isolation.
* **Credential-forwarding history:** Two 2026 GHSAs show how tricky OCI bearer auth and redirect headers remain to implement safely.
* **No built-in DNS injection yet (`#331`):** Limits custom SSRF-blocking DNS resolvers inside the upstream client without wrapping.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, pure Rust, CNCF ORAS org. | `2` credential-leak GHSAs in `2026`. |
| `rustls-tls-no-provider`, `deny.toml`, active (`2027-01`). | Pre-1.0 SemVer churn; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Clean pure-Rust replacement for `oras-go`. | Further auth/redirect bugs in OCI protocol. |
| `#331` enables strict SSRF DNS resolvers. | `default = [..., "test-registry"]` footgun. |

* **Strategic takeaway:** Adopt **`rust-oci-client`** as a wrapped **`Foundation`** crate pinned **`>= v0.20.0`** with `default-features = false`, `rustls-tls-no-provider`, and strict HTTPS/redirect tests.

---

## Competitive Positioning and TCO

| Dimension | rust-oci-client (`v0.20.0`) | oras-go (`v3.1.0`) | containers-image (`v5.36.2`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Foundation`** | **`Interop`** | **`Disqualified`** (archived) | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Go (`1.26.0`) | Go | Pure Rust |
| Primary role | Rust OCI registry client | Go OCI artifact SDK | Archived image lib | Local-first ADE |
| Published GHSAs | `2` (`2026`) | `16` (all `2026`) | `0` (archived) | N/A |

* **Operational TCO:** `$0` permissive license; trait wrapper absorbs pre-1.0 bumps and security patches cleanly.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Pulls and pushes OCI artifacts, Wasm components, and release bundles directly from Rust services.
* **Security engineer:** Audits credential-forwarding regressions (`GHSA-64r3-4m74-j6r5`, `GHSA-wxwj-qhpm-8xw3`) and TLS provider pins.
* **SRE / operator:** Tracks `oci-client >= 0.20.0` updates and blocks plain-HTTP registry token endpoints.
* **Developer:** Uses one async Rust client without spawning Go CLI subprocesses.
* **Switching costs and lock-in:** Low — OCI Distribution v1.1 API is open, and Sharbh's trait wrapper hides crate types completely.

---

## STRIDE Threat Model

| Category | Risk in rust-oci-client (`v0.20.0`) | Mitigation in Sharbh (`srx` Wrapper) |
| :--- | :--- | :--- |
| **Spoofing** | Registry redirects auth to rogue token host (`GHSA-wxwj-qhpm-8xw3`) | Allowlist HTTPS token hosts; pin **`>= v0.20.0`** |
| **Tampering** | Malicious blob or manifest bytes | Verify SHA-256 + `sigstore-rs` signature |
| **Repudiation** | Missing audit log of pulled digests | Record immutable digest receipt per pull |
| **Information Disclosure** | Credential forwarded on `Location` (`GHSA-64r3-4m74-j6r5`) | Strip `Authorization` across cross-origin hops |
| **Denial of Service** | Unbounded manifest/blob stream | Cap bytes and enforce request timeouts |
| **Elevation of Privilege** | `test-registry` or SSRF via custom DNS (`#331`) | Disable default features; block private IPs |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Credential sent over HTTP token server | Critical | Low | Registry password theft | Mock auth regression test | Pin **`>= v0.20.0`**; rotate token |
| Upload `Location` leaks credentials | Critical | Low | Arbitrary host steals token | Redirect test suite | Pin **`>= v0.20.0`**; strip auth header |
| Pre-1.0 API break (`v0.20` -> `v0.21`) | Low | High | Adapter crate compile error | `cargo check` | Update single wrapper module |
| Default `test-registry` inflates deps | Low | Medium | Extra dev crates in graph | `cargo tree` audit | Enforce `default-features = false` |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust cloud-native builders (`krustlet`, Wasm OCI loaders, `oras-project` adopters). |
| **Positioning & Messaging** | CNCF ORAS pure-Rust library for pulling and pushing OCI images and artifacts. |
| **Distribution & Acquisition Channels** | Distributed via crates.io (`oci-client`) and `oras-project/rust-oci-client` (`194` stars). |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); maintained by CNCF ORAS contributors. |
| **Sales Motion & Adoption Loop** | Drop-in Cargo dependency replacing Go CLI wrappers inside Rust daemons. |
| **Ecosystem, Partnerships & Moats** | Official ORAS umbrella plus `rustls-tls-no-provider` and `deny.toml` hygiene. |
| **Retention, Expansion & Risks** | Strong Rust ecosystem pull; two 2026 credential GHSAs highlight careful hardening needs. |

### Sharbh Counter-GTM Playbook

* **Hardened `Foundation` wrapper:** Pin **`>= v0.20.0`**, disable `default-features`, enable `rustls-tls-no-provider`, and enforce regression tests for both 2026 GHSAs.
* **No cross-origin auth:** Keep registry credentials isolated outside child workers and strip auth headers on cross-origin redirects.
* **End-to-end verification:** Pair `rust-oci-client` transport with `oci-spec-rs` types and `sigstore-rs` signature verification.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes rust-oci-client Effective Today

* Active CNCF **`Apache-2.0`** pure-Rust OCI client (`194` stars, `v0.20.0`) supporting `rustls-tls-no-provider`, `deny.toml`, and optional blocking/async modes.

### 2. How Sharbh Outperforms or Uses It

* **Wrapped `Foundation` crate:** Provides native Rust OCI Distribution transport behind a single Sharbh trait with zero Go runtime coupling.
* **Defense-in-depth auth:** Adds explicit HTTPS-only token-host checks, redirect auth-stripping tests, and `sigstore-rs` verification.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Forwarding credentials to untrusted HTTP token servers (`GHSA-wxwj-qhpm-8xw3`) or unvalidated `Location` redirects (`GHSA-64r3-4m74-j6r5`).
* Enabling `test-registry` inside production default features.
* Missing root `SECURITY.md` disclosure file.

---

## Primary Sources

* [oras-project/rust-oci-client Repository (Apache-2.0)](https://github.com/oras-project/rust-oci-client)
* [`oci-client` on crates.io / docs.rs](https://docs.rs/oci-client)
* [`GHSA-wxwj-qhpm-8xw3`: Plain-HTTP token server password leak](https://github.com/oras-project/rust-oci-client/security/advisories/GHSA-wxwj-qhpm-8xw3)
* [`GHSA-64r3-4m74-j6r5`: Blob upload `Location` credential leak](https://github.com/oras-project/rust-oci-client/security/advisories/GHSA-64r3-4m74-j6r5)
* [Issue `#331`: `ClientConfig::dns_resolver`](https://github.com/oras-project/rust-oci-client/issues/331)

---

## Cross-References

* [oci-spec-rs Dossier](../oci-spec-rs/README.md)
* [oras-go Dossier](../oras-go/README.md)
* [containers-image Dossier](../containers-image/README.md)
* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
