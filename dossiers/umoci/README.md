# umoci

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [opencontainers/umoci](https://github.com/opencontainers/umoci) ([umoci Docs](https://umo.ci))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`COPYING`)
* **Language / Stack:** **Go** (`1.24.0`) Open Containers Initiative image-layout manipulator (`image-spec v1.1.1`, `runtime-spec v1.3.0`, `filepath-securejoin v0.6.1`, `go-mtree v0.7.0`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **umoci** (`opencontainers/umoci`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `opencontainers/umoci` | SPDX `Apache-2.0` | release `v0.6.0` | stars `971` | pushed `2026-03-27` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Primary `umoci` binary supports `unpack`, `repack`, `raw`, `config`, `new`, `ls`, `stat`, `rm`, `tag`, `gc`, and `init`. |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`umo.ci`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `971` stars, `128` forks, `67` open issues, and `16` open PRs on `opencontainers/umoci` (`main` branch, HEAD `f5d1219aca` committed `2026-03-15`, pushed `2026-03-27`).
* **Verified releases:** Latest **`v0.6.0`** (`2025-10-15`), after `v0.5.1` (`2025-09-06`), `v0.5.0` (`2025-05-21`), and `v0.4.7` (`2021-04-06`).
* **Live Security Advisories (`1` historical, patched, verified `2026-12-31`):** `GHSA-9m95-8hx6-7p9v` / `CVE-2021-29136` `[medium]` (`2021-04-06`, patched `0.4.7`) allowed overwriting host files via a malicious layer symlink for `/`; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **OCI Image Spec `v1.1.1` support (`v0.6.0`, `2025-10-15`):** Manipulates OCI image layouts directly with `opencontainers/image-spec v1.1.1`, `runtime-spec v1.3.0`, and `go-digest v1.0.0`.
* **Rootless unpack and repack (`unpack.go`, `repack.go`, `moby/sys/user v0.4.0`, `userns v0.1.0`):** Supports unprivileged UID/GID mapping using `rootless-containers/proto` without running a root daemon.
* **Symlink traversal hardening (`cyphar/filepath-securejoin v0.6.1`):** Guards bundle extraction paths against container-layer symlink escapes (`CVE-2021-29136`).
* **Content-integrity verification (`vbatts/go-mtree v0.7.0`):** Generates and verifies mtree filesystem manifests during unpack-modify-repack cycles for deterministic layer diffs.
* **Removed legacy `oci-image-tool` dep (`v0.5.1`, `2025-09-06`):** Eliminates the external `oci-image-tool validate` requirement inside `umoci` workflows.
* **Parallel gzip and archive handling (`klauspost/pgzip v1.2.6`, `klauspost/compress v1.11.3`):** Compresses and extracts OCI tar layers faster across multi-core builders.
* **CLI and Go API split (`urfave/cli v1.22.12`, `api.go`, `mutate/`, `oci/`):** Exposes both a standalone CLI and reusable Go packages updated in `v0.5.0`.
* **Fuzzing infrastructure (`.clusterfuzzlite`, `Dockerfile.fuzz`, `AdaLogics/go-fuzz-headers`):** Fuzzes untrusted tar layer parsing and unpack paths continuously.
* **Governance and release signing (`GOVERNANCE.md`, `MAINTAINERS`, `umoci.keyring`):** Ships OCI-aligned project governance and PGP maintainer keyring for release verification.
* **Historical symlink overwrite fix (`GHSA-9m95-8hx6-7p9v` / `CVE-2021-29136`):** Patched a malicious layer symlink for `/` capable of overwriting host files in `0.4.7`.
* **Why Sharbh uses it as Interop:** **`umoci`** serves strictly as an optional external Go OCI-bundle **`Interop`** tool for unpacking/repacking container layouts without Docker daemons.

```mermaid
flowchart LR
    Layout["OCI Image Layout (image-spec v1.1.1)"] --> Unpack["umoci unpack (v0.6.0, rootless)"]
    Unpack --> Guard["filepath-securejoin v0.6.1 + go-mtree v0.7.0"]
    Guard --> Bundle["OCI Runtime Bundle (runtime-spec v1.3.0)"]
    Bundle --> Repack["umoci repack (pgzip) + gc"]
    Repack --> Layout
    Sharbh["Sharbh / srx-sandbox (Optional OCI Interop)"] --> Bundle
```

---

## Release Notes and Feature Evolution

* **`v0.6.0` (`2025-10-15`, `main` `f5d1219aca` `2026-03-15`, `971` stars, `Apache-2.0`):** Added OCI image specification `v1.1.1` support.
* **2025 revival after 4-year pause:** Followed `v0.5.1` (`2025-09-06`, dropped `oci-image-tool validate`), `v0.5.0` (`2025-05-21`, Go API updates), and `v0.4.7` (`2021-04-06`, `CVE-2021-29136` fix).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`--rootless`, `--uid-map`, `--gid-map`, `--image`, `--tag`, `--keep-dirlinks`, `--no-history`) and OCI layout paths (`index.json`, `oci-layout`, `blobs/`).
* **Trust scope:** Unpacking untrusted container layers writes filesystem entries, symlinks, and ownership maps onto host storage; always keep `--rootless` enabled inside isolated staging directories.
* **Keybindings:** None; non-interactive CLI and Go library.

---

## Developer Workflow Analysis

1. **Pin patched version floor:** Require `>= v0.6.0` (clearing `CVE-2021-29136` from `0.4.7` and adding OCI `v1.1.1`).
2. **Unpack rootless:** Run `umoci unpack --rootless --image layout:tag bundle` to avoid root host mutations.
3. **Modify and repack cleanly:** Edit rootfs inside sandboxed builds, then run `umoci repack` and `umoci gc`.
4. **Verify digests:** Combine with `regclient` or `sigstore-rs` to verify OCI digests and signatures before unpacking.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `971` stars, `128` forks, `67` open issues, and `16` open PRs on `opencontainers/umoci` (`Apache-2.0`).
* **Unpack/repack throughput:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived Go CLI).

---

## Security Posture, CVEs, and User Pain Points

* **Historical Advisory (`GHSA-9m95-8hx6-7p9v` / `CVE-2021-29136`, `[medium]`, `2021-04-06`):** Malicious OCI layer with symlink entry for `/` allowed overwriting host files; patched in **`0.4.7`**.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Aging compression dependency (`klauspost/compress v1.11.3`):** Ships a much older `compress` minor than current Go ecosystems.
* **Linux-centric rootless model:** User namespace mapping (`userns`) and `mtree` xattrs do not map cleanly to macOS or Windows developer hosts.

---

## Architectural Trade-offs and Limitations

* **Daemonless OCI layout CLI vs. Docker engine:** Lightweight, scriptable, and rootless-friendly, yet demands explicit digest verification and Linux namespace support.
* **Go reference implementation vs. pure-Rust sandbox:** Deeply aligned with OCI specs (`image-spec v1.1.1`), though outside Sharbh's pure-Rust core.
* **Sparse 2021–2025 history:** Resumed strong releases in 2025 (`v0.5.0`–`v0.6.0`) after a four-year gap following `v0.4.7`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, OCI ref impl, `v0.6.0` (`v1.1.1`). | Historical host-overwrite CVE (`CVE-2021-29136`). |
| Rootless unpack, `filepath-securejoin`, fuzzing. | Linux-focused, old `compress v1.11.3`, no `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Clean daemonless OCI bundle builder for CI. | Malicious tar layers targeting unpack paths. |
| Strong `go-mtree` diff verification. | Overlap with `buildah`, `skopeo`, and `regclient`. |

* **Strategic takeaway:** Keep **`umoci`** strictly as an optional external Linux OCI-bundle **`Interop`** tool pinned to `>= v0.6.0` and run with `--rootless`.

---

## Competitive Positioning and TCO

| Dimension | umoci (`v0.6.0`) | regclient (`v0.11.x`) | cross (`v0.2.5` / `main`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.24.0`) | Go | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | OCI layout unpack/repack | OCI registry client | Container cross-build/test | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** license; eliminates persistent container daemon memory costs in CI builders.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Unpacks, inspects, mutates, and repacks OCI image layouts deterministically without running Docker.
* **SRE / operator:** Uses `go-mtree` manifests and `--rootless` extraction to audit base container filesystem changes.
* **Developer:** Tests OCI runtime bundles locally with `runc` or `crun` inside Linux CI sandboxes.
* **Switching costs and lock-in:** Low — operates directly on standard OCI Image Spec `v1.1.1` directories; migration friction is zero, and churn triggers include macOS/Windows host limits or adopting `buildah`/`regclient` pipelines.

---

## STRIDE Threat Model

| Category | Risk in umoci (`v0.6.0`) | Mitigation in Sharbh (`srx` / Container Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Tampered OCI image pulled without signature | Verify OCI digests/signatures via `sigstore-rs` |
| **Tampering** | Symlink overwrite (`CVE-2021-29136`) | Pin **`>= v0.6.0`**, keep `filepath-securejoin` |
| **Repudiation** | Unrecorded layer edits between unpack/repack | Archive `go-mtree` manifests and image digests |
| **Information Disclosure** | Host files copied accidentally into repack | Build rootfs from clean staged dirs only |
| **Denial of Service** | Tar bomb or huge gzip layer exhausts disk | Enforce disk quotas and fuzz-checked limits |
| **Elevation of Privilege** | Running `umoci unpack` as root on untrusted layer | Always pass `--rootless` inside user namespaces |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Symlink overwrite (`CVE-2021-29136`) | High | Low | Host filesystem overwrite | Version audit / sandbox | Pin **`>= 0.4.7`** (`v0.6.0`) + `--rootless` |
| Old `compress v1.11.3` parser issue | Medium | Low | Failed/corrupt layer unpack | Security scanner | Run on trusted signed layers; track bumps |
| Missing `userns` support on host | Low | Medium | `unpack --rootless` fails | Exit status stderr | Run inside Linux runner with user namespaces |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor OCI / GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux container runtime engineers, distro builders, and daemonless CI pipeline owners. |
| **Positioning & Messaging** | Reference Open Containers Initiative tool for modifying and unpacking OCI image layouts. |
| **Distribution & Acquisition Channels** | Distributed via `opencontainers/umoci` (`971` stars), distro packages, Go install, and `umo.ci`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); OCI-governed project led by Aleksa Sarai (`cyphar`). |
| **Sales Motion & Adoption Loop** | Zero-daemon ergonomics paired with `skopeo` and `runc` power reproducible builds. |
| **Ecosystem, Partnerships & Moats** | Official `opencontainers` home, `filepath-securejoin`, and `go-mtree` provenance checks. |
| **Retention, Expansion & Risks** | Respected low-level primitive; narrow Linux niche and 2021–2025 gap limit broad reach. |

### Sharbh Counter-GTM Playbook

* **Daemonless OCI alignment:** Recommend `--rootless` `umoci >= v0.6.0` strictly inside Linux sandbox build lanes.
* **Signed-first extraction:** Never unpack untrusted layers without digest and signature verification (`sigstore-rs`).
* **Peer alignment:** Sits beside `regclient` and `cross` inside external container **`Interop`** workflows.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes umoci Effective Today

* Reference **`Apache-2.0`** OCI image tool (`971` stars, `128` forks, `v0.6.0`) on Go `1.24.0`, implementing OCI `image-spec v1.1.1`, `runtime-spec v1.3.0`, rootless unpack/repack, `filepath-securejoin v0.6.1`, `go-mtree v0.7.0`, ClusterFuzzLite, and patching `CVE-2021-29136` (`0.4.7`).

### 2. How Sharbh Outperforms or Uses It

* **External Linux OCI `Interop`:** Supports daemonless rootfs bundle workflows without embedding Go container tooling inside Sharbh.
* **Defense-in-depth extraction:** Requires `--rootless`, pinned `>= v0.6.0`, and pre-unpack signature checks.
* **Cross-platform core:** Sharbh's own sandbox stays native Rust across supported desktop hosts.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Extracting unverified container layers as root onto host filesystems (`CVE-2021-29136`).
* Shipping outdated compression minors (`klauspost/compress v1.11.3`) across multi-year release pauses.
* Missing root `SECURITY.md` disclosure file in filesystem-writing container tools.

---

## Primary Sources

* [opencontainers/umoci Repository (Apache-2.0)](https://github.com/opencontainers/umoci)
* [umoci `v0.6.0` Release Notes](https://github.com/opencontainers/umoci/releases/tag/v0.6.0)
* [GHSA-9m95-8hx6-7p9v / CVE-2021-29136 Advisory](https://github.com/opencontainers/umoci/security/advisories/GHSA-9m95-8hx6-7p9v)
* [umoci Documentation](https://umo.ci)

---

## Cross-References

* [regclient Dossier](../regclient/README.md)
* [cross Dossier](../cross/README.md)
* [sigstore-rs Dossier](../sigstore-rs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
