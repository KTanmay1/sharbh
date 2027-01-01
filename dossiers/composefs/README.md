# composefs

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [composefs/composefs](https://github.com/composefs/composefs)
* **Access & License:** Mixed copyleft and permissive — mostly `GPL-2.0-or-later` or **`Apache-2.0`** (`GPL-2.0-only` or **`Apache-2.0`** for erofs-derived parts), **plus standalone `LGPL-2.1-or-later` components** verified directly in root `COPYING` (GitHub API reports `NOASSERTION`)
* **Language / Stack:** **C** (`libcomposefs`, `tools/`, `meson.build`, `meson_options.txt`, `composefs.pc.in`, `composefs.spec.in`) combining Linux `overlayfs`, `EROFS`, and `fs-verity`
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **composefs** (`composefs/composefs`, redirect alias `containers/composefs`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `composefs/composefs` | SPDX `LGPL-2.1-or-later` | release `v1.0.8` | stars `715` | pushed `2026-09-20` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `mkcomposefs` and image mount tools built via Meson (`tools/`). |
| **TUI** | None | Non-interactive filesystem builder and mount utilities only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `715` stars, `57` forks, `35` open issues, and `9` open PRs on `composefs/composefs` (`main` branch, HEAD `ec2573a0f6` committed `2026-07-28`, pushed `2026-09-20`; redirect alias `containers/composefs`).
* **Verified releases:** Latest **`v1.0.8`** (`2025-01-03`, `#391`, Rust `0.1.3`), after `v1.0.7` (`2024-11-01`, relicensing cleanup), `v1.0.6` (`2024-09-16`, `mkcomposefs --from-file` fuzzing), and `v1.0.5` (`2024-08-16`, Meson build migration).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Mixed license boundary (`COPYING`):** Combines `GPL-2.0-or-later` or **`Apache-2.0`**, `GPL-2.0-only` or **`Apache-2.0`** (erofs-derived code), and standalone **`LGPL-2.1-or-later`** components.
* **Why Sharbh disqualifies it:** Standalone **`LGPL-2.1-or-later`** files violate Sharbh's permissive-only Cargo allowlist (`AGENTS.md` Section 1); Sharbh forbids source, header, or runtime linkage.
* **Content-addressed read-only trees (`overlayfs` + `EROFS`):** Separates compact read-only directory/metadata indexes (`EROFS`) from shared content-addressed backing files mapped through Linux `overlayfs`.
* **Cryptographic tree authentication (`fs-verity`):** Pins Merkle-tree `fs-verity` digests on both the metadata image and individual backing objects to block runtime tampering.
* **C core and pkg-config packaging (`libcomposefs`, `tools/`, `composefs.pc.in`, `composefs.spec.in`):** Targets Linux system integration and RPM packaging workflows.
* **Meson build system (`v1.0.5`, `meson.build`, `meson_options.txt`):** Replaced older autotools infrastructure to streamline distro builds and fuzzing targets.
* **Parser fuzzing (`v1.0.6`, `mkcomposefs --from-file`):** Hardened metadata parsing paths against malformed dumpfile inputs.
* **Relicensing cleanup (`v1.0.7`, `2024-11-01`):** Clarified per-file license headers across the repository while retaining standalone `LGPL-2.1-or-later` parts.
* **Companion Rust binding (`v1.0.8`, Rust `0.1.3`):** Tracked companion Rust binding metadata alongside `deny.toml`, `MAINTAINERS.md`, `AGENTS.md`, `.claude/`, `.gemini/`, and `.cursorrules`.
* **GitHub `NOASSERTION` trap:** Automated API scanners miss mixed `LGPL-2.1-or-later` clauses; direct root `COPYING` verification prevents accidental license contamination.
* **Clean-room Sharbh alternative:** Study only public `EROFS` + `fs-verity` concepts when designing Sharbh's own pure-Rust **`Apache-2.0`** content-addressed workspace snapshots.

```mermaid
flowchart LR
    Src["Container Rootfs / Dumpfile"] --> Build["mkcomposefs (--from-file)"]
    Build --> Meta["EROFS Metadata Image + fs-verity"]
    Build --> Blobs["Content-Addressed Backing Store"]
    Meta --> Mount["Linux overlayfs Mount"]
    Blobs --> Mount
    Sharbh["Sharbh Policy Gate"] --> Block["Disqualified: Standalone LGPL-2.1-or-later"]
```

---

## Release Notes and Feature Evolution

* **`v1.0.8` (`2025-01-03`, `#391`, Rust `0.1.3`, `main` `ec2573a0f6` `2026-07-28`, pushed `2026-09-20`):** Maintenance release following a quieter 2025–2026 cycle (`715` stars, `57` forks).
* **2024 foundation series:** Followed `v1.0.7` (`2024-11-01`, relicensing cleanup), `v1.0.6` (`2024-09-16`, `mkcomposefs --from-file` fuzzing), and `v1.0.5` (`2024-08-16`, Meson build migration).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Meson build flags (`meson_options.txt`), `composefs.pc.in`, `mkcomposefs` CLI options, and Linux kernel `overlayfs`/`fs-verity` mount options.
* **Trust scope:** Excluded from Sharbh builds and runtime dependencies (`Disqualified`); downstream Linux hosts running `bootc` own its kernel integration.
* **Keybindings:** Non-interactive C library and CLI utilities only.

---

## Developer Workflow Analysis

1. **Audit root `COPYING` directly:** Never trust GitHub API `NOASSERTION` on multi-licensed C repositories (`composefs` carries standalone `LGPL-2.1-or-later`).
2. **Block Cargo/C linkage:** Reject any crate or C header linking `libcomposefs` inside Sharbh workspaces.
3. **Study public concepts only:** Apply content-addressed read-only tree verification ideas cleanly inside pure-Rust `Apache-2.0` Sharbh snapshot modules.
4. **Delegate OS mounts externally:** Leave `composefs` execution solely to external Linux hosts (such as `bootc >= v1.17.7`).

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `715` stars, `57` forks, `35` open issues, and `9` open PRs on `composefs/composefs` (alias `containers/composefs`).
* **Mount latency & RAM overhead:** `Unmeasured` inside the Sharbh benchmark harness.
* **Release cadence:** Last tagged release `v1.0.8` (`2025-01-03`), last commit `ec2573a0f6` (`2026-07-28`), pushed `2026-09-20`.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs directly on `composefs/composefs` (note host-level sealed-boot advisories surfaced upstream in `bootc` `GHSA-g77m-w5pv-gphg` and `GHSA-9889-q45r-84v7`).
* **Missing root `SECURITY.md`:** Lacks a root `SECURITY.md` disclosure file.
* **Copyleft contamination risk:** Mixed `GPL-2.0`, `Apache-2.0`, and standalone `LGPL-2.1-or-later` components make accidental linkage risky for permissive Rust projects.
* **Slower release cadence:** Nearly two years since `v1.0.8` (`2025-01-03`) signals maintenance stability or slower upstream C velocity.

---

## Architectural Trade-offs and Limitations

* **Kernel-level `overlayfs` + `EROFS` efficiency vs. Linux-only portability:** Cannot run natively on macOS or Windows developer machines.
* **Memory-unsafe C library vs. pure Rust:** `libcomposefs` relies on manual C memory management and required `mkcomposefs --from-file` fuzzing (`v1.0.6`).
* **Mixed copyleft licensing vs. clean permissive reuse:** Standalone `LGPL-2.1-or-later` parts prevent direct Sharbh integration.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Zero active GHSAs; compact `EROFS`+`overlayfs` design. | Standalone **`LGPL-2.1-or-later`** in `COPYING`. |
| `fs-verity` cryptographic tree verification. | C codebase; no root `SECURITY.md`; Linux-only. |

| Opportunities | Threats |
| :--- | :--- |
| Clean-room inspiration for Sharbh verified snapshots. | Downstream sealed-boot misuse (`bootc` GHSAs). |
| Standard immutable rootfs layer on Linux hosts. | Nearly 2 years since `v1.0.8` tag (`2025-01-03`). |

* **Strategic takeaway:** Keep **`composefs`** **`Disqualified`** under Sharbh's license policy; document only observable content-addressed verification concepts for clean-room pure-Rust design.

---

## Competitive Positioning and TCO

| Dimension | composefs (`v1.0.8`) | bootc (`v1.17.7`) | butane (`v0.29.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | `LGPL-2.1-or-later` / `GPL-2.0` / `Apache-2.0` | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** (archived) | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Interop`** | **`Disqualified`** | Core platform |
| Implementation lang | C (`libcomposefs`) | Rust (13 crates) | Go (`1.24.0`) | Pure Rust |
| Primary role | Content-addressed Linux fs | Bootable OCI host manager | Ignition YAML transpiler | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `profile.thin` `5.8mb` bin | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** Legal review overhead from mixed `LGPL-2.1-or-later` and `GPL-2.0` components makes direct embedding costly; Sharbh keeps `$0` copyleft exposure by disqualifying it.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Linux distro engineer:** Shares read-only container image blobs across immutable OS deployments with `fs-verity` integrity.
* **Security engineer:** Verifies whole filesystem trees against signed Merkle digests at mount time.
* **Compliance auditor:** Inspects `COPYING` per-file license clauses to block `LGPL-2.1-or-later` leakage into permissive codebases.
* **Switching costs and lock-in:** High inside Linux boot pipelines — migrating away from `EROFS`+`fs-verity` metadata formats requires rebuilding host boot images and initramfs scripts; churn triggers include mixed-license compliance blocks or stalled `v1.0.x` C releases.

---

## STRIDE Threat Model

| Category | Risk in composefs (`v1.0.8`) | Mitigation in Sharbh (`srx` Policy Gate) |
| :--- | :--- | :--- |
| **Spoofing** | Caller trusts unverified metadata image digest | Cross-verify Merkle root in trusted boot policy |
| **Tampering** | Malformed dumpfile crashes `mkcomposefs` | No Sharbh linkage; clean-room Rust parsers only |
| **Repudiation** | Missing SPDX tags obscure legal provenance | Record direct `COPYING` audit (`Disqualified`) |
| **Information Disclosure** | C parser memory corruption leaks heap bytes | Exclude `libcomposefs` from Sharbh binaries |
| **Denial of Service** | Crafted metadata triggers mount/build failure | Isolate inside external Linux host pipelines |
| **Elevation of Privilege** | Unsafe C parsing under root mount privileges | Keep Sharbh user-space pure Rust (`Apache-2.0`) |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Accidental `LGPL-2.1-or-later` linkage | Critical | Low | License compliance breach | `cargo deny` / `COPYING` audit | Remove crate; enforce **`Disqualified`** gate |
| Unsigned host flag disables `fs-verity` | High | Low | Unverified Linux rootfs | Host `bootc` security audit | Patch host to `bootc >= v1.17.5` |
| C parser bug on untrusted dumpfile | High | Low | Build-time crash / memory flaw | Fuzzing (`v1.0.6`) | Keep out of Sharbh runtime |
| Missing root `SECURITY.md` | Low | Low | Slower vulnerability report | Repo hygiene check | Track distro security advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux kernel/distro engineers, container runtime maintainers, and `bootc` / `ostree` operators. |
| **Positioning & Messaging** | Opportunistic sharing and cryptographic verification for immutable Linux root filesystems. |
| **Distribution & Acquisition Channels** | Distributed via `composefs/composefs` (`715` stars, alias `containers/composefs`), Fedora/RHEL RPMs, and Meson builds. |
| **Pricing, Packaging & Monetization** | Free mixed `GPL-2.0` / `LGPL-2.1-or-later` / **`Apache-2.0`** OSS (`$0`). |
| **Sales Motion & Adoption Loop** | Embedded directly inside `ostree`, `bootc`, and container runtimes requiring `fs-verity` deduplication. |
| **Ecosystem, Partnerships & Moats** | Deep kernel alignment (`overlayfs`, `EROFS`, `fs-verity`) maintained by Red Hat / container engineers. |
| **Retention, Expansion & Risks** | Strong Linux distro footprint; mixed license terms and aging `v1.0.8` tag limit permissive cross-platform reuse. |

### Sharbh Counter-GTM Playbook

* **Zero copyleft leakage:** Enforce **`Disqualified`** status against `composefs` source, headers, and C linkage inside Sharbh.
* **Cross-platform pure Rust:** Build Sharbh content-addressed snapshot indexing in memory-safe **`Apache-2.0`** Rust that runs identically on macOS, Linux, and Windows.
* **Root `COPYING` check:** Audit raw license files on every `NOASSERTION` GitHub repository before granting `Interop` or `Foundation` verdicts.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes composefs Effective Today

* Focused Linux filesystem layer (`715` stars, `v1.0.8`) pairing `overlayfs`, `EROFS`, and `fs-verity` for deduplicated, Merkle-verified immutable root trees with zero direct GHSAs and `mkcomposefs --from-file` fuzzing (`v1.0.6`).

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `composefs` code, headers, prompts, and runtime linkage due to standalone `LGPL-2.1-or-later` components verified in root `COPYING`.
* **Clean-room pure-Rust concepts:** Reimplements content-addressed integrity verification cleanly in cross-platform **`Apache-2.0`** Rust without C memory unsafety or Linux kernel coupling.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Mixed `GPL-2.0` / `LGPL-2.1-or-later` / `Apache-2.0` licensing hidden behind GitHub `NOASSERTION`.
* Linux-only `overlayfs`/`EROFS` coupling and manual C memory management in security-critical parsers.
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [composefs/composefs Repository](https://github.com/composefs/composefs)
* [composefs Root COPYING License](https://github.com/composefs/composefs/blob/main/COPYING)
* [composefs `v1.0.8` Release Notes](https://github.com/composefs/composefs/releases/tag/v1.0.8)

---

## Cross-References

* [bootc Dossier](../bootc/README.md)
* [butane Dossier](../butane/README.md)
* [umoci Dossier](../umoci/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)