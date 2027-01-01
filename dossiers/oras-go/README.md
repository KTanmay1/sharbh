# oras-go

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [oras-project/oras-go](https://github.com/oras-project/oras-go) ([oras.land](https://oras.land))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`)
* **Language / Stack:** **Go** (`1.26.0`, `oras-go/v3`) OCI Registry As Storage client SDK (`opencontainers/go-digest v1.0.0`, `opencontainers/image-spec v1.1.1`, `ProtonMail/go-crypto v1.5.2`, `cloudflare/circl v1.6.3`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **oras-go** (`oras-project/oras-go`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `oras-project/oras-go` | SPDX `Apache-2.0` | release `v3.1.0` | stars `309` | pushed `2026-12-31` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | None | Go SDK library (`oras-go/v3`); companion CLI lives separately in `oras-project/oras`. |
| **TUI** | None | No interactive terminal UI. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Project site hosted at `oras.land` only. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `309` stars, `225` forks, `5` open issues, and `2` open PRs on `oras-project/oras-go` (`main` branch, HEAD `d0e871f577` committed and pushed `2026-12-31`, `#2068`).
* **Verified releases:** Latest **`v3.1.0`** (`2026-12-02`) and **`v2.7.1`** (`2026-12-08`), after `v3.0.0` (`2026-11-01`) and `v3.0.0-rc.5` (`2026-11-01`).
* **Live Security Advisories (`16` published GHSAs, ALL in 2026, verified `2027-01-01`):** `6` high, `8` medium, `2` low; **ships root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Go OCI artifact library (`oras-go/v3`, `go 1.26.0`):** Powers OCI artifact push/pull/copy/verify inside `cosign`, `ignition`, `helm`, and CNCF tooling.
* **OCI Image Spec compliance (`opencontainers/go-digest v1.0.0`, `opencontainers/image-spec v1.1.1`):** Standardizes content-addressed manifests, referrers graphs, and digest verification.
* **Strong governance files:** Ships root **`SECURITY.md`**, `AGENTS.md`, `MIGRATION_GUIDE.md`, `OWNERS.md`, `CODEOWNERS`, `RELEASING.md`, and `.golangci.yml`.
* **File-store symlink breakout cluster (`6` high/med GHSAs):** Includes `GHSA-w5pc-9hjv-25h7` (`2026-12-16`, `resolveWritePath` lexical vs raw `..`), `GHSA-jjpp-fvm5-h54c` (unpack root symlink), `GHSA-2hhj-vj64-hx3j` (`file.Store` terminal symlink), `GHSA-m37j-52j7-pjw7` (`pushDir` symlink chain), `GHSA-fxhp-mv3v-67qp` (relative hardlink CWD escape), and `GHSA-8xwf-rjm4-xvhv`.
* **Metadata-sink symlink flaw (`GHSA-jh75-xv39-vhvx` `[medium]`, `2026-10-18`):** Out-of-root file timestamp/mode changes via terminal-symlink metadata sinks during tar extraction.
* **Cross-origin redirect credential leaks (`GHSA-jxpm-75mh-9fp7` `[high]`, `GHSA-7gjm-w475-vvhx` `[medium]`, `GHSA-xc97-9f2f-9hrx` `[medium]`, `GHSA-vh4v-2xq2-g5cg` `[low]`):** Unvalidated `Location` headers, second-hop bypasses, OAuth2 bodies, custom headers, and TLS client certs forwarded cross-origin.
* **SSRF & loopback bypass cluster (`GHSA-h7vf-4x9w-h99v`, `GHSA-xf85-363p-868w`, `GHSA-mm27-wq9c-mxxr`):** Unvalidated `Link` pagination headers, Bearer realm URLs, and `localhost` realm checks bypassing IP-literal filters.
* **Digest-shadowing flaw (`GHSA-hm27-2gvg-v8gq` `[medium]`, `2026-12-16`):** `org.opencontainers.image.ref.name` in `index.json` shadowed digest references during `Resolve` and `Copy`.
* **Remote-digest panic (`GHSA-mm3p-9qjq-j454` `[medium]`, `2026-10-22`):** Malformed referrer digest returned from a registry panicked `Repository.Fetch`.
* **Crypto and serialization deps:** Pulls `ProtonMail/go-crypto v1.5.2`, `cloudflare/circl v1.6.3`, `BurntSushi/toml v1.6.0`, `gopkg.in/yaml.v3 v3.0.1`, and `golang.org/x/sync v0.25.0`.
* **Why Sharbh uses it as Interop:** Sharbh implements pure-Rust artifact handling without Go runtimes; **`oras-go`** acts as an external Go **`Interop`** library and an extraordinary `2026` security-regression checklist.

```mermaid
flowchart LR
    Ref["OCI Ref / Digest / Index"] --> OG["oras-go v3.1.0 (registry/remote)"]
    OG --> Auth["Bearer Realm / Redirect / Link Guards"]
    OG --> Store["content/file + Tar Extract"]
    Store --> Check["Reject Symlink / Hardlink / .. Escapes"]
    Sharbh["Sharbh / srx-oci (16-GHSA Security Checklist)"] --> Check
```

---

## Release Notes and Feature Evolution

* **`v3.1.0` (`2026-12-02`) and `v2.7.1` (`2026-12-08`, `main` `d0e871f577` `2026-12-31`, `309` stars, `Apache-2.0`):** Active dual-branch maintenance closing a wave of December 2026 file-store and redirect advisories.
* **Heavy 2026 hardening cycle:** `16` published GHSAs spanned `2026-06-11` through `2026-12-16` across `v2.x` and `v3.x`, plus retracted `v3.0.x-dev` module tags.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Go API structs (`ClientBuilder`, `content/file.Store`, `content/oci`, `registry/remote`) documented in `MIGRATION_GUIDE.md` and `docs/`.
* **Trust scope:** External Go callers MUST upgrade past `v3.1.0` / `v2.7.1` (or latest patched tags) because `16` GHSAs affected `2026` releases directly.
* **Keybindings:** Library SDK only; zero interactive controls.

---

## Developer Workflow Analysis

1. **Require patched `v3.x` / `v2.x` tags:** Audit Go transitives (e.g., `ignition`, `gittuf`, `cosign`) to confirm patched `oras-go` versions are linked.
2. **Copy all 16 failure classes into Rust tests:** Verify Sharbh's OCI/tar extractors and HTTP clients block symlink/hardlink escapes, second-hop redirect credential leaks, `localhost` SSRF, and digest shadowing.
3. **Never forward creds on redirects:** Strip `Authorization`, custom headers, and client certs across cross-origin redirect hops unconditionally.
4. **Separate lexical cleaning from handle opens:** Never validate a cleaned path string and then write via the raw uncleaned path (`GHSA-w5pc-9hjv-25h7`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `309` stars, `225` forks, `5` open issues, and `2` open PRs on `oras-project/oras-go` (`Apache-2.0`).
* **2026 advisory surge:** **`16`** published GHSAs during 2026 (`6` high, `8` medium, `2` low) — zero pre-2026 GHSAs.
* **Copy throughput & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **High (`6`, all 2026):** `GHSA-w5pc-9hjv-25h7` (`resolveWritePath` lexical vs raw `..`), `GHSA-jjpp-fvm5-h54c` (unpack root symlink), `GHSA-2hhj-vj64-hx3j` (`file.Store` terminal symlink), `GHSA-m37j-52j7-pjw7` (`pushDir` tar symlink chain), `GHSA-fxhp-mv3v-67qp` (relative hardlink CWD escape), and `GHSA-jxpm-75mh-9fp7` (`Location` credential forwarding).
* **Medium (`8`, all 2026):** `GHSA-hm27-2gvg-v8gq` (`ref.name` digest shadow), `GHSA-7gjm-w475-vvhx` (custom headers + TLS client cert redirect), `GHSA-mm3p-9qjq-j454` (referrer digest panic), `GHSA-xc97-9f2f-9hrx` (second-hop redirect + OAuth2 body), `GHSA-jh75-xv39-vhvx` (tar symlink timestamp/mode), `GHSA-h7vf-4x9w-h99v` (`Link` SSRF), `GHSA-xf85-363p-868w` (Bearer realm SSRF/downgrade), and `GHSA-8xwf-rjm4-xvhv` (`file.Store` symlink).
* **Low (`2`, all 2026):** `GHSA-mm27-wq9c-mxxr` (`localhost` realm loopback bypass) and `GHSA-vh4v-2xq2-g5cg` (redirect credential forwarding).
* **Strong disclosure hygiene:** **Ships root `SECURITY.md`** and closed issues swiftly (`5` open issues, `2` open PRs).

---

## Architectural Trade-offs and Limitations

* **Broad OCI artifact SDK flexibility vs. huge `2026` vulnerability burst:** Handling arbitrary tar stores, OAuth realms, pagination links, and redirects in Go produced `16` distinct security flaws in 6 months.
* **Go SDK runtime:** Not directly usable inside Sharbh's pure-Rust workspace without spawning external Go tools.
* **Breaking `v2` -> `v3` migration:** Maintaining dual release lines (`v2.7.1`, `v3.1.0`) multiplies backport work across downstream Go consumers.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, CNCF standard, root `SECURITY.md`. | **`16` GHSAs in 2026** (`6` high, `8` med, `2` low). |
| Clean backlog (`5` issues, `2` PRs), `v3.1.0`. | Dual `v2`/`v3` lines; Go-only runtime. |

| Opportunities | Threats |
| :--- | :--- |
| Goldmine `16`-bug test matrix for Sharbh HTTP/tar. | Downstream Go apps lagging patched `oras-go`. |
| Standard OCI referrers spec reference. | Repeat symlink/redirect bypass regressions. |

* **Strategic takeaway:** Keep **`oras-go`** strictly as external ecosystem **`Interop`**; convert all 16 of its 2026 advisories into permanent pure-Rust Sharbh security tests.

---

## Competitive Positioning and TCO

| Dimension | oras-go (`v3.1.0`) | tough (`v0.24.1`) | bindgen (`v0.73.2`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** and **`MIT`** | **`BSD-3-Clause`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.26.0`) | Rust (5 crates) | Rust workspace | Pure Rust |
| Primary role | OCI artifact Go SDK | Rust TUF repo client | C/C++ FFI generator | Local-first ADE |
| 2026 GHSAs | `16` (6H, 8M, 2L) | `3` (`11` total) | `0` | N/A |

* **Operational TCO:** `$0` **`Apache-2.0`** license; downstream Go fleets incur significant update churn across the `2026` advisory wave.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Pushes, pulls, and copies OCI artifacts and referrers programmatically inside Go infrastructure tools.
* **Security engineer:** Mines `16` real-world 2026 tar, symlink, SSRF, and redirect advisories to audit registry clients.
* **SRE / operator:** Tracks `oras-go` version bumps across downstream CNCF binaries (`ignition`, `helm`, `cosign`).
* **Developer:** Integrates `oras-go/v3` content-addressed OCI stores cleanly via `MIGRATION_GUIDE.md`.
* **Switching costs and lock-in:** Low — open OCI Distribution and Image Specifications keep registries portable; migration friction stays small, and churn triggers include dual `v2`/`v3` API churn and frequent `2026` security patches.

---

## STRIDE Threat Model

| Category | Risk in oras-go (`v3.1.0`) | Mitigation in Sharbh (`srx` / Rust Core) |
| :--- | :--- | :--- |
| **Spoofing** | `ref.name` shadows digest (`GHSA-hm27-2gvg-v8gq`) | Resolve immutable SHA-256 digests exclusively |
| **Tampering** | Symlink/hardlink escapes (`GHSA-w5pc-9hjv-25h7` etc.) | Descriptor-pinned extraction; reject links |
| **Repudiation** | Malformed referrer panics fetch (`GHSA-mm3p-9qjq-j454`) | Non-panicking typed Rust parsers |
| **Information Disclosure** | Redirect leaks headers/certs (`GHSA-7gjm-w475-vvhx`) | Strip auth/certs on every cross-origin hop |
| **Denial of Service** | `Link`/realm SSRF probes loopback (`GHSA-mm27-wq9c-mxxr`) | Resolve DNS once; block loopback/private IPs |
| **Elevation of Privilege** | File store overwrites host files outside root | Confinement via `cap-std`-style handles |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `resolveWritePath` / symlink escape | Critical | High | Arbitrary host file write | Tar/file fuzz tests | Use descriptor-pinned Rust ops |
| Redirect leaks auth/TLS client cert | Critical | Medium | Registry credential theft | Multi-hop redirect test | Strip creds on all cross-origin hops |
| `localhost` realm SSRF bypass | Medium | Medium | Internal network probe | DNS-resolved IP check | Block loopback/link-local post-DNS |
| `ref.name` shadows pinned digest | High | Low | Supply-chain substitution | Digest resolution test | Never fall back from digest to tag |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | CNCF Go tool authors, container registry integrators, and OCI artifact distributors. |
| **Positioning & Messaging** | Official Go client SDK implementing the OCI Distribution and ORAS specifications. |
| **Distribution & Acquisition Channels** | Distributed via `oras-project/oras-go` (`309` stars, `225` forks), `pkg.go.dev`, and `oras.land`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); CNCF sandbox project. |
| **Sales Motion & Adoption Loop** | Embedded directly inside major Go CLIs (`ignition`, `helm`, `cosign`, `oras`). |
| **Ecosystem, Partnerships & Moats** | De-facto Go reference implementation of OCI 1.1 referrers and artifact stores. |
| **Retention, Expansion & Risks** | Deep CNCF embedding; `2026`'s 16 GHSAs highlight the peril of path-string and HTTP-redirect edge cases. |

### Sharbh Counter-GTM Playbook

* **Sixteen-GHSA regression suite:** Translate every 2026 `oras-go` flaw (lexical vs raw paths, multi-hop redirects, `localhost` SSRF, digest shadowing) into Sharbh Rust tests.
* **Pure-Rust secret proxy:** Keep registry credentials strictly outside redirect-following HTTP stacks.
* **Zero Go runtime inside `srxd`:** Track `oras-go` solely as external ecosystem `Interop`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes oras-go Effective Today

* Canonical CNCF **`Apache-2.0`** Go OCI artifact SDK (`309` stars, `225` forks, `v3.1.0` / `v2.7.1`) with root **`SECURITY.md`**, active maintainer response (`5` open issues), and deep OCI 1.1 compliance.

### 2. How Sharbh Outperforms or Uses It

* **External `Interop` + security benchmark:** Informs Sharbh's pure-Rust HTTP, secret-proxy, and archive-extraction defenses across 16 real-world 2026 failure modes.
* **Stronger invariants by construction:** Rejects path-string validation, strips credentials across redirect hops, and refuses digest-to-tag shadowing.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Validating cleaned path strings while writing raw uncleaned paths (`GHSA-w5pc-9hjv-25h7`).
* Forwarding auth headers, OAuth bodies, or TLS client certs across redirects (`GHSA-7gjm-w475-vvhx`, `GHSA-xc97-9f2f-9hrx`).
* IP-literal-only SSRF filters bypassed by `localhost` (`GHSA-mm27-wq9c-mxxr`).

---

## Primary Sources

* [oras-project/oras-go Repository (Apache-2.0)](https://github.com/oras-project/oras-go)
* [oras-go `v3.1.0` Release Notes](https://github.com/oras-project/oras-go/releases/tag/v3.1.0)
* [oras-go Security Advisories (`16` GHSAs)](https://github.com/oras-project/oras-go/security/advisories)

---

## Cross-References

* [crane (go-containerregistry) Dossier](../crane/README.md)
* [Ignition Dossier](../ignition/README.md)
* [tough Dossier](../tough/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)