# crun

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [containers/crun](https://github.com/containers/crun)
* **Access & License:** Copyleft **`GPL-2.0-or-later`** (`COPYING`) for the `crun` binary and **`LGPL-2.1-or-later`** (`COPYING.libcrun`) for `libcrun`
* **Language / Stack:** **C** (`libcrun`, `libocispec`, `krun`, Autotools `configure.ac`/`Makefile.am`, `flake.nix`, `crun.keyring`) fast OCI container runtime
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **crun** (`containers/crun`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `containers/crun` | SPDX `GPL-2.0-or-later` | release `1.32` | stars `4288` | pushed `2026-12-26` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `crun` (plus optional `krun` microVM flavor) implementing the OCI Runtime Specification in C. |
| **TUI** | None | Non-interactive OCI container runtime daemon/CLI only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation lives in `docs/` and manpages (`crun.1.md`, `krun.1.md`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `4,288` stars, `491` forks, `60` open issues, and `13` open PRs on `containers/crun` (`main` branch, HEAD `00f4f3334c` committed and pushed `2026-12-26`, `#2542`).
* **Verified releases:** Latest **`1.32`** (`2026-12-18`), after `1.31` (`2026-11-12`), `1.30.1` (`2026-09-25`), and `1.30` (`2026-09-24`).
* **Live Security Advisories (`11` published GHSAs, incl. `8` in 2026, verified `2027-01-01`):** **Ships root `SECURITY.md` AND `THREAT_MODEL.md`**.

---

## Core Concepts and Technical Mechanisms

* **Copyleft license block (`COPYING`, `COPYING.libcrun`):** Binary ships under **`GPL-2.0-or-later`** and shared library under **`LGPL-2.1-or-later`**; both violate Sharbh's permissive allowlist (`AGENTS.md` Section 1).
* **Low-overhead C OCI runtime (`libcrun`, `libocispec`):** Default container runtime for Fedora and Podman, targeting smaller RSS and faster spawn than Go-based `runc`.
* **Optional microVM backend (`krun`):** Embeds `libkrun` execution paths for VM-isolated container workloads (`krun.1.md`).
* **Strong security documentation (`SECURITY.md`, `THREAT_MODEL.md`, `crun.keyring`):** Ships both root disclosure guidance and a formal threat model alongside signed releases.
* **TOCTOU host-write advisory (`GHSA-pr58-cg48-f76c` `[high]`, `2026-12-18`):** Race condition in `tmpcopyup` allowed a shared-volume container to write host files such as `/proc/sys`.
* **Checkpoint/restore bind-mount escape (`GHSA-2mxx-58qc-p466` `[high]`, `2026-11-12`):** Malicious container image could bind-mount arbitrary host directories across checkpoint/restore.
* **Rootful `krun` + `passt` privilege escalation (`GHSA-5f8q-v9f3-rhvj` `[high]`, `2026-10-05`):** Executed container payloads with host root permission under rootful `krun` + `passt`.
* **Read-only remount & `/dev` symlink escapes (`GHSA-jj7h-4c3m-j6wf`, `GHSA-5j66-q287-fhqw`, `GHSA-j87h-qqch-77vc`, `GHSA-7vwr-4279-7gq5`):** Repeated 2026 bugs followed image-controlled `/proc` and `/dev` symlinks during stdio reopen, remount, and device setup.
* **`exec -u` parsing & earlier advisories (`GHSA-4vg2-xjqj-7chj`, `GHSA-f42g-r5jj-qh4j`, `GHSA-wr4f-w546-m398`, `GHSA-w969-8gp4-95wr`):** Includes `2026` `-u` privesc, `2025` `.krun_config.json` symlink attack (`[high]`), `2022` inheritable caps, and `2019` breakout (`[high]`).
* **Autotools & Nix build surface (`configure.ac`, `Makefile.am`, `flake.nix`, `AGENTS.md`, `design-docs/`):** Linux-centric C build graph paired with `.oss-scanner` and CodeQL automation.
* **Clean-room Sharbh alternative:** Study only `THREAT_MODEL.md` and `2026` symlink/TOCTOU lessons while building pure-Rust **`Apache-2.0`** sandboxing (`srx-sandbox-sys`) using descriptor-relative calls.

```mermaid
flowchart LR
    OCI["OCI Bundle + Rootfs"] --> Parse["libocispec + crun 1.32"]
    Parse --> Setup["libcrun Mounts / /dev / tmpcopyup"]
    Setup --> Iso["Namespaces / cgroups / Optional krun"]
    Iso --> Run["Container Process"]
    Sharbh["Sharbh Policy Gate"] --> Block["Disqualified: GPL-2.0 / LGPL-2.1 + 8 2026 GHSAs"]
```

---

## Release Notes and Feature Evolution

* **`1.32` (`2026-12-18`, `main` `00f4f3334c` `2026-12-26`, `4,288` stars, `GPL-2.0-or-later`):** Patched `GHSA-pr58-cg48-f76c` (`tmpcopyup` TOCTOU `[high]`).
* **Heavy late-2026 security cadence:** `1.31` (`2026-11-12`) fixed `GHSA-2mxx-58qc-p466` and `GHSA-jj7h-4c3m-j6wf`; `1.30.1` (`2026-09-25`) and `1.30` (`2026-09-24`) followed `GHSA-5j66-q287-fhqw` and `GHSA-j87h-qqch-77vc`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** OCI `config.json` bundles, Podman/CRI-O runtime configs, `configure.ac` build flags, and `THREAT_MODEL.md` assumptions.
* **Trust scope:** Excluded from Sharbh builds and runtime dependencies (`Disqualified`); external Linux hosts running `crun` must stay on **`>= 1.32`**.
* **Keybindings:** Non-interactive C OCI runtime binary only.

---

## Developer Workflow Analysis

1. **Enforce `Disqualified` license boundary:** Reject linking `libcrun` or bundling `crun` inside Sharbh's **`Apache-2.0`** workspace.
2. **Mine `2026` advisories for Rust sandbox tests:** Verify Sharbh's `srx-sandbox-sys` rejects `/dev` and `/proc` symlink traversal and `tmpcopyup`-style TOCTOU races.
3. **Require `>= 1.32` on external Linux CI hosts:** Never allow older `crun` runtimes vulnerable to `GHSA-pr58-cg48-f76c` or `GHSA-2mxx-58qc-p466`.
4. **Ship root `THREAT_MODEL.md`:** Mirror `crun`'s discipline of documenting container trust boundaries alongside `SECURITY.md`.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `4,288` stars, `491` forks, `60` open issues, and `13` open PRs on `containers/crun`.
* **2026 advisory density:** `8` of `11` total published GHSAs landed during 2026 (`3` high, `2` medium, `3` low).
* **Spawn latency & RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **High-severity 2026 GHSAs (`3`):** `GHSA-pr58-cg48-f76c` (`2026-12-18`, `tmpcopyup` TOCTOU to `/proc/sys`), `GHSA-2mxx-58qc-p466` (`2026-11-12`, checkpoint/restore arbitrary host bind mount), and `GHSA-5f8q-v9f3-rhvj` (`2026-10-05`, rootful `krun`+`passt` root execution).
* **Medium/Low 2026 GHSAs (`5`):** `GHSA-jj7h-4c3m-j6wf` (`/proc` RO remount redirect), `GHSA-5j66-q287-fhqw` (`/dev/null` symlink chown/write), `GHSA-j87h-qqch-77vc` (`/dev/console` symlink), `GHSA-7vwr-4279-7gq5` (`/dev` symlink), and `GHSA-4vg2-xjqj-7chj` (`crun exec -u` parse privesc).
* **Historical GHSAs (`3`):** `GHSA-f42g-r5jj-qh4j` (`[high]`, `2025`, `.krun_config.json` symlink), `GHSA-wr4f-w546-m398` (`2022`), and `GHSA-w969-8gp4-95wr` (`[high]`, `2019`).
* **Strong disclosure hygiene:** **Ships root `SECURITY.md`**, `THREAT_MODEL.md`, and `crun.keyring`.

---

## Architectural Trade-offs and Limitations

* **Ultra-fast C spawn vs. symlink/TOCTOU attack surface:** Writing low-level Linux mount/device setup in C yields low latency, yet `2026` saw 8 separate breakout and symlink bugs.
* **Linux-only OCI runtime:** Cannot provide native sandboxing on macOS or Windows developer machines.
* **Copyleft `GPL-2.0-or-later` / `LGPL-2.1-or-later`:** Prevents direct embedding or derivative reuse in Sharbh.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| `4,288` stars, fast C runtime, `THREAT_MODEL.md`. | **`GPL-2.0-or-later`** / **`LGPL-2.1-or-later`**. |
| Root `SECURITY.md`, `crun.keyring`, active fixes. | `8` GHSAs in 2026 (`3` high) across mounts/symlinks. |

| Opportunities | Threats |
| :--- | :--- |
| `2026` GHSA set hardens Sharbh `srx-sandbox-sys`. | Recurring TOCTOU bugs in C container setup. |
| Reference `THREAT_MODEL.md` documentation layout. | Rust runtimes (`youki`) competing on memory safety. |

* **Strategic takeaway:** Keep **`crun`** **`Disqualified`** (`GPL-2.0`/`LGPL-2.1`); convert its 2026 symlink and TOCTOU advisories into regression tests for Sharbh's pure-Rust sandbox crates.

---

## Competitive Positioning and TCO

| Dimension | crun (`1.32`) | youki (ref) | gittuf (`v0.19.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`GPL-2.0-or-later`** / `LGPL-2.1+` | **`Apache-2.0`** | **`Apache-2.0`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | Tracked separately | **`Interop`** | Core platform |
| Implementation lang | C (`libcrun`) | Rust | Go (`1.27.3`) | Pure Rust |
| Primary role | Fast OCI container runtime | Rust OCI runtime | Git security policy layer | Local-first ADE |
| 2026 GHSAs | `8` (`11` total) | N/A | `5` (all 2026) | N/A |

* **Operational TCO:** High copyleft compliance barrier and heavy 2026 patching cadence (`1.30`, `1.30.1`, `1.31`, `1.32` across 12 weeks).

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Runs fast, low-memory OCI containers on Podman/CRI-O Linux hosts with minimal spawn overhead.
* **SRE / operator:** Patches high-severity runtime breakouts rapidly (`1.32`) across production container fleets.
* **Security engineer:** Studies root `THREAT_MODEL.md` and `2026` symlink/TOCTOU advisories to harden custom sandboxes.
* **Switching costs and lock-in:** Low — standard OCI Runtime Specification allows swapping between `crun`, `runc`, and `youki` via one config line; migration friction stays small, and churn triggers include the `2026` GHSA wave or copyleft embedding blocks.

---

## STRIDE Threat Model

| Category | Risk in crun (`1.32`) | Mitigation in Sharbh (`srx` Policy Gate) |
| :--- | :--- | :--- |
| **Spoofing** | Image replaces `/proc` or `/dev` paths | Open descriptors with `openat2` / `O_NOFOLLOW` |
| **Tampering** | `tmpcopyup` TOCTOU writes `/proc/sys` (`GHSA-pr58-cg48-f76c`) | Avoid path-based host copy-up races |
| **Repudiation** | Missing runtime version hides unpatched hosts | Enforce `crun >= 1.32` on external runners |
| **Information Disclosure** | Host bind-mount read via checkpoint/restore | Exclude `crun` from Sharbh runtime |
| **Denial of Service** | Rootfs remount disruption (`GHSA-jj7h-4c3m-j6wf`) | Pin read-only mounts strictly via fd handles |
| **Elevation of Privilege** | Rootful `krun`+`passt` / `exec -u` privesc | Run agent sandboxes rootless & pure Rust |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `tmpcopyup` TOCTOU host write | Critical | Medium | Host `/proc/sys` tamper | GHSA / version check | Upgrade external host to **`1.32+`** |
| Checkpoint/restore host bind mount | Critical | Low | Full container escape | Advisory audit | Upgrade external host to **`1.31+`** |
| `/dev` symlink host file chown | High | Medium | Host file compromise | Mount audit | Upgrade host to **`1.30+`** |
| Copyleft linkage inside Sharbh | Critical | Low | License breach | `cargo deny` gate | Keep **`Disqualified`** |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux distro engineers, Podman/Fedora/RHEL operators, and CRI-O Kubernetes fleets. |
| **Positioning & Messaging** | Fast, tiny-footprint C OCI runtime replacing heavier Go runtimes (`runc`). |
| **Distribution & Acquisition Channels** | Distributed via `containers/crun` (`4,288` stars), Fedora/RHEL/Debian packages, and Nix flakes. |
| **Pricing, Packaging & Monetization** | Free **`GPL-2.0-or-later`** / **`LGPL-2.1-or-later`** OSS (`$0`). |
| **Sales Motion & Adoption Loop** | Ships as default Podman runtime on major Linux distros, driving massive passive adoption. |
| **Ecosystem, Partnerships & Moats** | Tight `containers` org integration (`podman`, `buildah`, `libkrun`, `crun.keyring`). |
| **Retention, Expansion & Risks** | Strong Linux footprint; 2026's 8 GHSAs sharpen interest in memory-safe Rust runtimes. |

### Sharbh Counter-GTM Playbook

* **Eight-advisory hardening matrix:** Convert every 2026 `crun` symlink, TOCTOU, and remount bug into automated `srx-sandbox-sys` tests.
* **Pure-Rust permissive sandboxing:** Refuse copyleft C runtime linkage; keep Sharbh cross-platform and **`Apache-2.0`**.
* **Adopt threat-model rigor:** Mirror `crun`'s root `SECURITY.md` + `THREAT_MODEL.md` pairing.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes crun Effective Today

* High-speed C OCI runtime (`4,288` stars, `1.32`) with default Podman/Fedora deployment, optional `krun` microVM mode, signed releases (`crun.keyring`), root **`SECURITY.md`**, and **`THREAT_MODEL.md`**.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Excluded from Sharbh builds and linkage due to **`GPL-2.0-or-later`** (`COPYING`) and **`LGPL-2.1-or-later`** (`COPYING.libcrun`).
* **Safer pure-Rust design:** Sharbh uses memory-safe descriptor-pinned Rust sandboxing (`srx-sandbox-sys`) avoiding C symlink/TOCTOU pitfalls.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Path-based `/dev`, `/proc`, and `tmpcopyup` operations vulnerable to symlink and TOCTOU escapes (`8` GHSAs in 2026).
* Rootful microVM networking paths (`krun` + `passt`) that escalate container payloads to host root.
* Copyleft `GPL-2.0` / `LGPL-2.1` licensing incompatible with Sharbh's **`Apache-2.0`** core.

---

## Primary Sources

* [containers/crun Repository (GPL-2.0 / LGPL-2.1)](https://github.com/containers/crun)
* [crun `1.32` Release Notes](https://github.com/containers/crun/releases/tag/1.32)
* [GHSA-pr58-cg48-f76c Advisory](https://github.com/containers/crun/security/advisories/GHSA-pr58-cg48-f76c)
* [GHSA-2mxx-58qc-p466 Advisory](https://github.com/containers/crun/security/advisories/GHSA-2mxx-58qc-p466)

---

## Cross-References

* [OSTree Dossier](../ostree/README.md)
* [bootc Dossier](../bootc/README.md)
* [gittuf Dossier](../gittuf/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)