# OSTree

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [ostreedev/ostree](https://github.com/ostreedev/ostree) ([OSTree Docs](https://ostreedev.github.io/ostree/))
* **Access & License:** Copyleft **`LGPL-2.0-or-later`** verified directly from root `COPYING` (GNU Library General Public License Version 2, June 1991; GitHub API reports `NOASSERTION`)
* **Language / Stack:** **C** (`libostree`, `libglnx`, `bsdiff`, Autotools `configure.ac`/`Makefile.am`, `Justfile`, `coccinelle`) with `rust-bindings/` and `deny.toml`
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **OSTree** (`ostreedev/ostree`, redirect alias `GNOME/ostree`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `ostreedev/ostree` | SPDX `LGPL-2.0-or-later` | release `v2026.8` | stars `1726` | pushed `2026-12-23` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `ostree` CLI for git-like immutable OS tree commits, pulls, static deltas, and deployments. |
| **TUI** | None | Non-interactive terminal output only. |
| **Desktop GUI** | None | No bundled desktop shell. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`ostreedev.github.io/ostree/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,726` stars, `393` forks, `436` open issues, and `79` open PRs on `ostreedev/ostree` (`main` branch, HEAD `0f8a717e59` committed `2026-12-23`, `#3730`; redirect alias `GNOME/ostree`).
* **Verified releases:** Latest **`v2026.8`** (`2026-12-23`), after `v2026.7` (`2026-11-13`), `v2026.6` (`2026-10-30`), and `v2026.5` (`2026-10-23`).
* **Live Security Advisories (`7` published GHSAs, incl. `6` in 2026, verified `2027-01-01`):** `GHSA-phq3-47fg-9gvv` `[high]`, `GHSA-cp2j-qv7x-wcw4` `[high]`, `GHSA-7pq7-3pmj-9wp6` `[medium]`, `GHSA-xppc-j946-vcj7` `[medium]`, `GHSA-7cgc-gp99-6jmm` `[medium]`, `GHSA-67f3-qw4m-mv3w` `[low]`, and `GHSA-gqf4-p3gv-g8vw` `[low]`; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Copyleft license block (`COPYING`):** Direct root inspection confirms **GNU Library General Public License Version 2 (`LGPL-2.0-or-later`)**, hidden behind GitHub API `NOASSERTION`.
* **Why Sharbh disqualifies it:** `LGPL-2.0-or-later` violates Sharbh's permissive Cargo allowlist (`AGENTS.md` Section 1); Sharbh forbids linking `libostree` or `rust-bindings/` in `srx`.
* **Content-addressed OS tree model:** Stores bootable Linux filesystem trees as immutable git-like objects deduplicated by SHA-256 digests.
* **Atomic deployment and rollback (`Makefile-switchroot.am`, `Makefile-boot.am`):** Updates `/boot` and `/ostree` deployments atomically so failed upgrades roll back cleanly on reboot.
* **Static delta engine (`bsdiff`, LZMA):** Generates compact binary deltas between OS commits to reduce bandwidth on constrained edge networks.
* **C core and GLib heritage (`libostree`, `libglnx`, Autotools `configure.ac`/`Makefile.am`):** Relies on manual C memory management and GLib assertions (`g_assert`), driving multiple 2026 memory/path advisories.
* **Companion Rust bindings (`Cargo.toml`, `rust-bindings/`, `deny.toml`):** Exposes thin wrappers over C `libostree`, which still inherit `LGPL-2.0-or-later` and C parser risk.
* **Summary signature gap (`GHSA-phq3-47fg-9gvv` `[high]`, `2026-11-13`):** Remote mirrors omitting the summary file caused pulls to skip `sign-verify-summary` enforcement.
* **Checkout path traversal bugs (`GHSA-cp2j-qv7x-wcw4` `[high]`, `GHSA-7pq7-3pmj-9wp6` `[medium]`, `2026-10-23`):** Crafted whiteouts stripped to `..` deleting destination parents, while union-mode checkouts followed planted symlinks outside target roots.
* **Static delta parser flaws (`GHSA-xppc-j946-vcj7`, `GHSA-7cgc-gp99-6jmm`, `GHSA-67f3-qw4m-mv3w`):** Integer truncation heap overflow in 32-bit `bspatch`, unbounded LZMA decompression bombs, and unsigned index `g_assert` aborts.
* **Clean-room Sharbh alternative:** Study only observable content-addressed atomic-rollback concepts for Sharbh's pure-Rust **`Apache-2.0`** snapshot store.

```mermaid
flowchart LR
    Remote["Remote Mirror / Static Delta"] --> Pull["ostree pull + LZMA + bspatch"]
    Pull --> Verify["Summary Signature Check (GHSA-phq3-47fg-9gvv)"]
    Verify --> Check["Checkout / Whiteouts / Union Mode"]
    Check --> Deploy["Atomic Linux Deployment"]
    Sharbh["Sharbh Policy Gate"] --> Block["Disqualified: LGPL-2.0-or-later + C Risk"]
```

---

## Release Notes and Feature Evolution

* **`v2026.8` (`2026-12-23`, `main` `0f8a717e59`, `1,726` stars, `LGPL-2.0-or-later`):** Release cadence spiked in late 2026 with `v2026.7` (`2026-11-13`), `v2026.6` (`2026-10-30`), and `v2026.5` (`2026-10-23`) closing a cluster of high/medium security advisories.
* **Active C maintenance:** Continues heavy patch churn (`436` open issues, `79` open PRs) alongside downstream transition toward OCI-native `bootc`.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `/etc/ostree/remotes.d/`, repo `config` files, GPG/Ed25519 keyring paths, and Autotools `configure.ac` build flags.
* **Trust scope:** Excluded from Sharbh builds and dependencies (`Disqualified`); external Linux hosts running `ostree` must track **`>= v2026.8`** aggressively.
* **Keybindings:** Non-interactive C CLI utility only.

---

## Developer Workflow Analysis

1. **Inspect raw `COPYING` files:** Catch `LGPL-2.0-or-later` whenever GitHub API reports `NOASSERTION`.
2. **Exclude `libostree` and `rust-bindings/`:** Keep Sharbh workspaces strictly free of copyleft C system libraries.
3. **Require `>= v2026.8` on external hosts:** Never run older 2026 builds exposed to whiteout deletion (`GHSA-cp2j-qv7x-wcw4`) or skipped summary verification (`GHSA-phq3-47fg-9gvv`).
4. **Apply clean-room Rust concepts:** Implement content-addressed rollback in memory-safe pure Rust with strict decompression caps and path-traversal guards.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,726` stars, `393` forks, `436` open issues, and `79` open PRs on `ostreedev/ostree` (alias `GNOME/ostree`).
* **Advisory surge:** `6` of `7` published GHSAs landed in H2 2026 (`2026-08-05` to `2026-11-13`).
* **Pull throughput & Idle RSS:** `Unmeasured` inside the Sharbh benchmark harness.

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-phq3-47fg-9gvv` `[high]` (`2026-11-13`):** Pull skipped `sign-verify-summary` verification when a remote mirror served no summary file.
* **`GHSA-cp2j-qv7x-wcw4` `[high]` (`2026-10-23`):** Crafted whiteout filename stripped to `..`, causing `--whiteouts` checkout to delete the destination's parent directory.
* **`GHSA-7pq7-3pmj-9wp6` `[medium]` (`2026-10-23`):** Union-mode checkout followed an attacker-planted symlink and wrote outside the destination directory.
* **`GHSA-xppc-j946-vcj7` `[medium]` (`2026-08-05`):** Heap buffer overflow via integer truncation in static delta `bspatch` on 32-bit systems.
* **`GHSA-7cgc-gp99-6jmm` `[medium]` (`2026-08-05`):** Unbounded LZMA decompression bomb allowed DoS during static delta processing.
* **`GHSA-67f3-qw4m-mv3w` `[low]` (`2026-11-13`):** Unsigned static delta index let a mirror trigger a `g_assert` abort during pull.
* **`GHSA-gqf4-p3gv-g8vw` `[low]` (`2022-07-22`):** Out-of-bounds reads inside `ed25519` verification code; **no root `SECURITY.md`**.

---

## Architectural Trade-offs and Limitations

* **Proven Linux OS deduplication vs. C memory safety debt:** Decades of production use coexist with 2026 heap-overflow, decompression-bomb, and path-traversal advisories.
* **Custom mirror protocol vs. standard OCI registries:** Requires dedicated repo tooling compared to `bootc` and standard container registries.
* **Copyleft `LGPL-2.0-or-later` vs. permissive Rust:** Prevents direct linking inside Sharbh's **`Apache-2.0`** workspace.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Mature atomic OS rollback (`1,726` stars). | **`LGPL-2.0-or-later`** in `COPYING` (`NOASSERTION`). |
| Compact `bsdiff`/LZMA static deltas; `v2026.8`. | `6` GHSAs in 2026 (`2` high); no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Clean-room inspiration for atomic Rust rollbacks. | Mirror downgrade skips (`GHSA-phq3-47fg-9gvv`). |
| Clear lesson on bounded decompression & symlinks. | Shift to OCI-native `bootc` workflows. |

* **Strategic takeaway:** Keep **`OSTree`** **`Disqualified`** (`LGPL-2.0-or-later`); treat its six 2026 advisories as a security checklist for Sharbh's pure-Rust snapshot/unpacker code.

---

## Competitive Positioning and TCO

| Dimension | OSTree (`v2026.8`) | composefs (`v1.0.8`) | bootc (`v1.17.7`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`LGPL-2.0-or-later`** | `LGPL-2.1+` / `GPL-2.0` mixed | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Disqualified`** | **`Disqualified`** | **`Interop`** | Core platform |
| Implementation lang | C (`libostree`, GLib) | C (`libcomposefs`) | Rust (13 crates) | Pure Rust |
| Primary role | Git-like OS tree manager | Read-only overlay+EROFS fs | Bootable OCI host manager | Local-first ADE |
| 2026 GHSAs | `6` (`7` total) | `0` direct | `3` (all patched) | N/A |

* **Operational TCO:** High compliance and C-patching overhead (`6` GHSAs in 4 months); Sharbh avoids both by keeping `ostree` strictly out of its dependency tree.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Linux distro maintainer:** Commits, signs, and distributes atomic OS tree updates across fleet endpoints.
* **Embedded/edge operator:** Ships bandwidth-saving `bsdiff` static deltas to remote devices.
* **Security auditor:** Hunts fail-open signature skips, symlink escapes, and decompression bombs in C update clients.
* **Switching costs and lock-in:** High — custom repo layouts, static delta formats, and remote GPG/Ed25519 configs make migration off `ostree` slow; churn triggers include the 2026 GHSA wave, `LGPL-2.0-or-later` constraints, and OCI-native `bootc` adoption.

---

## STRIDE Threat Model

| Category | Risk in OSTree (`v2026.8`) | Mitigation in Sharbh (`srx` Policy Gate) |
| :--- | :--- | :--- |
| **Spoofing** | Missing summary skips signature check (`GHSA-phq3-47fg-9gvv`) | Fail closed whenever signature metadata is absent |
| **Tampering** | Whiteout `..` / symlink escapes (`GHSA-cp2j-qv7x-wcw4`, `GHSA-7pq7-3pmj-9wp6`) | Enforce canonical path confinement in Rust |
| **Repudiation** | Missing root `SECURITY.md` fragments triage | Record direct `COPYING` & GHSA audit here |
| **Information Disclosure** | `ed25519` / `bspatch` OOB reads (`GHSA-gqf4-p3gv-g8vw`) | Zero C `libostree` linkage in Sharbh |
| **Denial of Service** | Unbounded LZMA bomb / `g_assert` abort (`GHSA-7cgc-gp99-6jmm`, `GHSA-67f3-qw4m-mv3w`) | Enforce hard byte caps & non-panicking Rust |
| **Elevation of Privilege** | Privileged checkout deletes parent dirs | Run unpackers with least privilege & capability dirs |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Mirror omits summary, skipping verify | Critical | Medium | Unsigned OS update accepted | Security audit / GHSA | Fail closed; patch host `>= v2026.8` |
| Whiteout `..` deletes parent dir | Critical | Low | Host filesystem destruction | Checkout test / GHSA | Patch host `>= v2026.5` (`v2026.8`) |
| Unbounded LZMA decompression bomb | Medium | Medium | Host OOM / hung updater | Byte-limit monitor | Enforce strict decompression caps |
| Accidental `LGPL-2.0` linkage | Critical | Low | License policy breach | `cargo deny` / `COPYING` audit | Enforce **`Disqualified`** gate |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Linux distro engineers, Flatpak runtimes, automotive/edge OS vendors, Fedora/RHEL teams. |
| **Positioning & Messaging** | Git for operating system binaries with atomic upgrades and static delta transport. |
| **Distribution & Acquisition Channels** | Distributed via `ostreedev/ostree` (`1,726` stars, alias `GNOME/ostree`), distro packages, and `ostreedev.github.io/ostree/`. |
| **Pricing, Packaging & Monetization** | Free **`LGPL-2.0-or-later`** OSS (`$0`); backed by Red Hat / open-source distro communities. |
| **Sales Motion & Adoption Loop** | Adopted as foundational backend inside Fedora Silverblue, Flatpak, and legacy `bootc` layers. |
| **Ecosystem, Partnerships & Moats** | Deep Linux boot, `systemd`, and Flatpak integration spanning over a decade. |
| **Retention, Expansion & Risks** | Entrenched footprint; heavy 2026 advisory burst and C/Autotools complexity encourage OCI-first alternatives. |

### Sharbh Counter-GTM Playbook

* **Six-bug security checklist:** Turn every 2026 `ostree` GHSA into mandatory Sharbh unit tests — fail closed on missing signatures, reject `..`/symlink escapes, cap decompression bytes, and avoid `g_assert`-style panics on untrusted indexes.
* **Pure-Rust permissive core:** Keep **`OSTree`** strictly **`Disqualified`** and build atomic rollback in memory-safe **`Apache-2.0`** Rust.
* **Root `COPYING` verification:** Always inspect raw license text on `NOASSERTION` GitHub repositories.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes OSTree Effective Today

* Battle-tested **`LGPL-2.0-or-later`** OS tree manager (`1,726` stars, `v2026.8`) delivering atomic bootable rollbacks and bandwidth-efficient `bsdiff`/LZMA static deltas.

### 2. How Sharbh Outperforms or Uses It

* **Strictly `Disqualified`:** Sharbh excludes `libostree` and `rust-bindings/` under `AGENTS.md` Section 1 (`LGPL-2.0-or-later` verified in root `COPYING`).
* **Hardened clean-room design:** Reimplements rollback semantics in safe pure-Rust **`Apache-2.0`** code immune to C heap overflows and missing-summary downgrade bugs.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Failing open when an optional signature summary file disappears (`GHSA-phq3-47fg-9gvv`).
* Unbounded LZMA decompression, `g_assert` aborts, 32-bit integer truncation, and symlink/whiteout escapes.
* Copyleft `LGPL-2.0-or-later` licensing masked by GitHub `NOASSERTION` and missing root `SECURITY.md`.

---

## Primary Sources

* [ostreedev/ostree Repository](https://github.com/ostreedev/ostree)
* [OSTree Root COPYING (`LGPL-2.0`)](https://github.com/ostreedev/ostree/blob/main/COPYING)
* [GHSA-phq3-47fg-9gvv Advisory](https://github.com/ostreedev/ostree/security/advisories/GHSA-phq3-47fg-9gvv)
* [GHSA-cp2j-qv7x-wcw4 Advisory](https://github.com/ostreedev/ostree/security/advisories/GHSA-cp2j-qv7x-wcw4)
* [GHSA-7cgc-gp99-6jmm Advisory](https://github.com/ostreedev/ostree/security/advisories/GHSA-7cgc-gp99-6jmm)

---

## Cross-References

* [bootc Dossier](../bootc/README.md)
* [composefs Dossier](../composefs/README.md)
* [Ignition Dossier](../ignition/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)