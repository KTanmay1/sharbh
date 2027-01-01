# bootc

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [bootc-dev/bootc](https://github.com/bootc-dev/bootc) ([bootc Docs](https://bootc-dev.github.io/bootc/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE-APACHE`) and **`MIT`** (`LICENSE-MIT`) — verified directly from root `LICENSE` (GitHub API reports `NOASSERTION` due to pointer `LICENSE` file)
* **Language / Stack:** **Rust** 13-crate workspace (`blockdev`, `cli`, `etc-merge`, `initramfs`, `lib`, `mount`, `ostree-ext`, `system-reinstall-bootc`, `sysusers`, `tests-integration`, `tmpfiles`, `utils`, `xtask`, `resolver = "2"`) for bootable OCI Linux containers
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **bootc** (`bootc-dev/bootc`, redirect alias `containers/bootc`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `bootc-dev/bootc` | SPDX `Apache-2.0` | release `v1.17.7` | stars `2435` | pushed `2026-12-29` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `bootc` (`upgrade`, `switch`, `install`, `status`, `rollback`, `edit`, `config-diff`) plus `system-reinstall-bootc`. |
| **TUI** | None | Non-interactive terminal status and journal output only. |
| **Desktop GUI** | None | No bundled desktop shell. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`bootc-dev.github.io/bootc/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,435` stars, `267` forks, `399` open issues, and `84` open PRs on `bootc-dev/bootc` (`main` branch, HEAD `37cc156681` committed and pushed `2026-12-29`; redirect alias `containers/bootc`).
* **Verified releases:** Latest **`v1.17.7`** (`2026-12-21`, journal field fix), after `v1.17.6` (`2026-12-08`, `#2668`, `config-diff`), `v1.17.5` (`2026-11-20`, sealed composefs security fixes), and `v1.17.4` (`2026-11-04`, `#2591`).
* **Live Security Advisories (`3` historical, all patched, verified `2027-01-01`):** `GHSA-m8qr-gmf2-7x39` (`[high]`, `2026-12-07`), `GHSA-g77m-w5pv-gphg` (`[high]`, `2026-11-20`), and `GHSA-9889-q45r-84v7` (`[medium]`, `2026-11-20`); **ships root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **13-crate Rust workspace (`resolver = "2"`):** Splits duties across `blockdev`, `cli`, `etc-merge`, `initramfs`, `lib`, `mount`, `ostree-ext`, `system-reinstall-bootc`, `sysusers`, `tests-integration`, `tmpfiles`, `utils`, and `xtask`.
* **Strict compiler safety lints:** Enforces `unsafe_code = "deny"`, `unused_must_use = "forbid"`, `dead_code = "deny"`, and `disallowed_methods = "deny"` across workspace crates.
* **OCI-native bootable host updates:** Treats standard OCI container images as atomic, rollback-capable Linux operating system deployments via `bootc upgrade` and `bootc switch`.
* **Sealed composefs integration (`composefs-ctl 0.10.0`):** Supports authenticated read-only root trees backed by `fs-verity` digests, hardened in `v1.17.5` after two high/medium boot-path advisories.
* **Capability-scoped filesystem helpers (`cap-std-ext 5.1.2`, `camino 1.1.6`, `canon-json 0.2.1`):** Restricts path traversal and standardizes UTF-8 paths and canonical JSON serialization.
* **Three-stage size profile (`profile.thin`):** Tracks binary footprint optimization from `140mb` down to `12mb` and `5.8mb` across release build profiles.
* **External host binary delegation:** Invokes `skopeo`, `podman`, `ostree`, `zstd`, `setpriv`, `systemctl`, and `chcon` rather than reimplementing every system tool in-process.
* **Disabled legacy `ostree` remote feature (`#2295`):** Trims legacy remote transport code in favor of standard OCI registry distribution paths.
* **Repository governance and policy files:** Ships `deny.toml`, root **`SECURITY.md`**, `GOVERNANCE.md`, `ADOPTERS.md`, `AGENTS.md`, `.claude/`, `.gemini/`, and `.cursorrules`.
* **Config inspection (`v1.17.6`, `#2668`, `config-diff`):** Adds structured diff visibility for `/etc` configuration drift across immutable image generations.
* **Why Sharbh uses it as Interop:** Sharbh builds local-first ADE workloads in pure Rust; **`bootc`** operates strictly as an optional external immutable Linux host target (`Interop`), never as a Sharbh runtime dependency.

```mermaid
flowchart LR
    OCI["OCI Bootable Image (Registry)"] --> Pull["skopeo / ostree-ext / bootc cli"]
    Pull --> Seal["composefs-ctl 0.10.0 + fs-verity"]
    Seal --> Root["bootc-root-setup + etc-merge + config-diff"]
    Root --> Host["Atomic Linux Boot / Rollback"]
    Sharbh["Sharbh / srx-deploy (Immutable Host Interop)"] --> Pull
```

---

## Release Notes and Feature Evolution

* **`v1.17.7` (`2026-12-21`, `main` `37cc156681` `2026-12-29`, `2,435` stars, `Apache-2.0` / `MIT`):** Fixed a journal field formatting defect on top of `v1.17.6` (`2026-12-08`, `#2668`, `config-diff`).
* **Security hardening (`v1.17.5`, `2026-11-20`):** Closed `GHSA-g77m-w5pv-gphg` and `GHSA-9889-q45r-84v7` in sealed composefs boot verification; `main` later patched `GHSA-m8qr-gmf2-7x39` (`2026-12-07`, agent-written CI workflow secret exposure). Preceded by `v1.17.4` (`2026-11-04`, `#2591`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `/etc/bootc/`, `/usr/lib/bootc/kargs.d/`, OCI image labels (`containers.bootc`), and `etc-merge` / `sysusers` / `tmpfiles` rules.
* **Trust scope:** Manages privileged root filesystem deployments, bootloader entries, and `fs-verity` root verification; require signed images and pinned `>= v1.17.7` builds.
* **Keybindings:** Non-interactive CLI tool; no TUI keybindings exist.

---

## Developer Workflow Analysis

1. **Pin patched host releases:** Run **`>= v1.17.7`** so sealed composefs fixes (`v1.17.5`) and `config-diff` (`v1.17.6`) remain active.
2. **Enforce signed image policies:** Verify OCI container signatures before staging `bootc upgrade` or `bootc switch` on production hosts.
3. **Gate agent-authored CI changes:** Require mandatory human review before CI workflows touch repository secrets (`GHSA-m8qr-gmf2-7x39` lesson).
4. **Diff local `/etc` state:** Run `bootc config-diff` during fleet rollouts to catch unexpected mutable host drift.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,435` stars, `267` forks, `399` open issues, and `84` open PRs on `bootc-dev/bootc` (`Apache-2.0` and `MIT`, alias `containers/bootc`).
* **Binary size profile (`profile.thin`):** Documented upstream reduction from `140mb` to `12mb` and `5.8mb`.
* **Upgrade time & Idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-m8qr-gmf2-7x39` `[high]` (`2026-12-07`, patched `main`):** Agent-written workflow changes ran with repository secrets **before** human review, exposing privileged CI credentials to unreviewed agent edits.
* **`GHSA-g77m-w5pv-gphg` `[high]` (`2026-11-20`, patched `1.17.5`):** Sealed composefs boot took `fs-verity` enforcement settings from unsigned disk state (`meta.json` and `images/refs/`).
* **`GHSA-9889-q45r-84v7` `[medium]` (`2026-11-20`, patched `1.17.5`):** Failed `bootc-root-setup` execution could still switch root into an unverified `/sysroot`.
* **Disclosure hygiene:** **Ships root `SECURITY.md`**, `deny.toml`, and `unsafe_code = "deny"`; GitHub API returns `NOASSERTION` only because root `LICENSE` points to `LICENSE-APACHE` and `LICENSE-MIT`.

---

## Architectural Trade-offs and Limitations

* **Immutable OCI host simplicity vs. external tool chain:** Delegates pulling, compression, and SELinux labeling to `skopeo`, `podman`, `ostree`, `zstd`, `setpriv`, `systemctl`, and `chcon`.
* **Sealed composefs security vs. early-boot complexity:** Combining `meta.json`, `fs-verity`, and `bootc-root-setup` creates subtle trust-boundary failure modes (`GHSA-g77m-w5pv-gphg`, `GHSA-9889-q45r-84v7`).
* **Copyleft ecosystem adjacency:** While `bootc` itself stays **`Apache-2.0`** and **`MIT`**, its optional `composefs` and `ostree` runtime stack pulls copyleft Linux components on the host.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`** / **`MIT`**, Rust `unsafe_code = "deny"`. | `3` patched GHSAs (`2` high, `1` medium). |
| Root `SECURITY.md`, `GOVERNANCE.md`, `profile.thin`. | Relies on 7 external system binaries (`skopeo`, `ostree`). |

| Opportunities | Threats |
| :--- | :--- |
| Atomic immutable OS targets for Sharbh runners. | Agent CI secret leaks (`GHSA-m8qr-gmf2-7x39`). |
| `config-diff` (`v1.17.6`) eases fleet drift audits. | Downstream `composefs` (`LGPL-2.1+`) licensing boundary. |

* **Strategic takeaway:** Keep **`bootc`** strictly as an optional external Linux host deployment target (`Interop`); Sharbh enforces zero copyleft linkage and gates agent PR workflows against secrets.

---

## Competitive Positioning and TCO

| Dimension | bootc (`v1.17.7`) | composefs (`v1.0.8`) | butane (`v0.29.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** and **`MIT`** | `LGPL-2.1-or-later` / `GPL-2.0` mixed | **`Apache-2.0`** (archived) | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Disqualified`** | **`Disqualified`** | Core platform |
| Implementation lang | Rust (13 crates) | C (`libcomposefs`) | Go (`1.24.0`) | Pure Rust |
| Primary role | Bootable OCI host manager | Read-only overlay+EROFS fs | Ignition YAML transpiler | Local-first ADE |
| Idle RAM / footprint | `profile.thin` `5.8mb` bin | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` dual-permissive license; reduces fleet drift by unifying container and OS image pipelines on standard OCI registries.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Builds and deploys bootable Linux CI runners and edge hosts directly from OCI Containerfiles.
* **SRE / operator:** Rolls back broken OS upgrades atomically and inspects `/etc` drift with `config-diff` (`v1.17.6`).
* **Security engineer:** Seals host root trees with `composefs` and `fs-verity` while tracking root `SECURITY.md` advisories.
* **Switching costs and lock-in:** Moderate — OCI Containerfile layers stay portable across registries, yet migrating host disk layouts, kargs, and `etc-merge` rules away from `ostree`/`bootc` adds friction; churn triggers include sealed-boot CVEs or host binary breakage across `skopeo`/`ostree`.

---

## STRIDE Threat Model

| Category | Risk in bootc (`v1.17.7`) | Mitigation in Sharbh (`srx` / Host Interop) |
| :--- | :--- | :--- |
| **Spoofing** | Unsigned disk `meta.json` disables `fs-verity` | Pin **`>= v1.17.5`** (`GHSA-g77m-w5pv-gphg` fix) |
| **Tampering** | Unreviewed agent PR alters CI workflow files | Block secret access on agent PRs (`GHSA-m8qr-gmf2-7x39`) |
| **Repudiation** | Unattributed OS rollback hides host drift | Log OCI digest and `config-diff` snapshot |
| **Information Disclosure** | CI secrets leaked to agent-authored workflow | Isolate secrets behind human approval gates |
| **Denial of Service** | Broken `bootc-root-setup` stalls host reboot | Pin **`>= v1.17.7`** and stage canary nodes |
| **Elevation of Privilege** | Failed root setup switches into unverified `/sysroot` | Enforce **`v1.17.5+`** fail-closed boot abort (`GHSA-9889-q45r-84v7`) |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Agent CI workflow secret leak | Critical | Medium | Compromised signing/repo secrets | Branch rule / GHSA scan | Rotate secrets; apply `GHSA-m8qr-gmf2-7x39` fix |
| Unsigned `meta.json` bypasses `fs-verity` | High | Low | Compromised sealed rootfs | Boot audit / version check | Upgrade to **`>= v1.17.5`** |
| Switch root into unverified `/sysroot` | High | Low | Host integrity failure | Initramfs exit status | Upgrade to **`>= v1.17.5`** |
| Missing external host binary | Medium | Low | Failed `upgrade` or `install` | Preflight `PATH` check | Restore `skopeo`/`ostree`/`zstd` package |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux platform teams, edge/automotive fleets, Fedora/CentOS/RHEL immutable host operators. |
| **Positioning & Messaging** | Transactional, bootable Linux containers built with standard OCI images and Rust safety. |
| **Distribution & Acquisition Channels** | Distributed via `bootc-dev/bootc` (`2,435` stars, alias `containers/bootc`), distro packages, and `ADOPTERS.md`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** and **`MIT`** OSS (`$0`); commercially backed by Red Hat / Fedora ecosystem. |
| **Sales Motion & Adoption Loop** | Existing Docker/Podman teams build bootable hosts using familiar `Containerfile` syntax. |
| **Ecosystem, Partnerships & Moats** | Deep OCI, `ostree-ext`, `composefs`, and `systemd` integration across enterprise Linux distros. |
| **Retention, Expansion & Risks** | High momentum; agent-CI security (`GHSA-m8qr-gmf2-7x39`) and sealed-boot complexity demand vigilance. |

### Sharbh Counter-GTM Playbook

* **Learn from `GHSA-m8qr-gmf2-7x39`:** Never run agent-authored CI workflow diffs with repository secrets before human approval inside Sharbh.
* **Host-only boundary:** Deploy CI runners onto `bootc >= v1.17.7` hosts without linking `bootc`, `ostree`, or `composefs` crates into `srx`.
* **License audit hygiene:** Verify root pointer `LICENSE` files directly so `NOASSERTION` never masks dual permissive licenses.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes bootc Effective Today

* Mature 13-crate Rust workspace (`2,435` stars, `v1.17.7`, **`Apache-2.0`** and **`MIT`**) with `unsafe_code = "deny"`, `unused_must_use = "forbid"`, `profile.thin` (`5.8mb`), root **`SECURITY.md`**, `config-diff` (`v1.17.6`), and atomic OCI host upgrades.

### 2. How Sharbh Outperforms or Uses It

* **Optional immutable host `Interop`:** Lets operators run Sharbh CI agents on transactional `bootc >= v1.17.7` Linux hosts.
* **Strict fail-closed agent CI lesson:** Codifies `GHSA-m8qr-gmf2-7x39` controls so Sharbh never grants unreviewed agent workflows access to CI secrets.
* **Clean license separation:** Keeps `composefs` and `ostree` runtime components strictly outside the Sharbh Cargo workspace.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Reading security-enforcement flags from unsigned disk metadata (`meta.json`, `images/refs/`).
* Failing open into an unverified `/sysroot` after a failed setup check.
* Running unreviewed agent-authored workflow edits with repository secrets.

---

## Primary Sources

* [bootc-dev/bootc Repository (Apache-2.0 / MIT)](https://github.com/bootc-dev/bootc)
* [bootc Official Documentation](https://bootc-dev.github.io/bootc/)
* [GHSA-m8qr-gmf2-7x39 Advisory](https://github.com/bootc-dev/bootc/security/advisories/GHSA-m8qr-gmf2-7x39)
* [GHSA-g77m-w5pv-gphg Advisory](https://github.com/bootc-dev/bootc/security/advisories/GHSA-g77m-w5pv-gphg)
* [GHSA-9889-q45r-84v7 Advisory](https://github.com/bootc-dev/bootc/security/advisories/GHSA-9889-q45r-84v7)

---

## Cross-References

* [composefs Dossier](../composefs/README.md)
* [butane Dossier](../butane/README.md)
* [umoci Dossier](../umoci/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)