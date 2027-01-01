# Ignition

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [coreos/ignition](https://github.com/coreos/ignition) ([Ignition Docs](https://coreos.github.io/ignition/))
* **Access & License:** Open-source permissive, **`Apache-2.0`** (`LICENSE`, `NOTICE`)
* **Language / Stack:** **Go** (`1.26.0`) first-boot provisioning utility (`butane/`, `oras.land/oras-go/v2 v2.6.2`, `opencontainers/image-spec v1.1.1`, `aws-sdk-go-v2 v1.47.8`, `coreos/go-systemd/v22 v22.7.0`, `coreos/vcontext`, `gopkg.in/yaml.v3 v3.0.1`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Ignition** (`coreos/ignition`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `coreos/ignition` | SPDX `Apache-2.0` | release `v2.28.0` | stars `1002` | pushed `2026-12-23` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `ignition` initramfs provisioning runner and `ignition-validate` schema checker, plus merged `butane/` tooling. |
| **TUI** | None | Non-interactive early-boot daemon and validator only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | Documentation site only (`coreos.github.io/ignition/`). |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `1,002` stars, `299` forks, `150` open issues, and `17` open PRs on `coreos/ignition` (`main` branch, HEAD `7086719b79` committed and pushed `2026-12-23`, `#2385` OCI resource fetching).
* **Verified releases:** Latest **`v2.28.0`** (`2026-10-15`), after `v2.27.0` (`2026-09-01`, native Butane YAML boot support), `v2.26.0` (`2026-02-23`), and `v2.25.1` (`2026-01-08`).
* **Live Security Advisories (`1` historical, patched, verified `2027-01-01`):** `GHSA-hj57-j5cw-2mwp` (`[medium]`, `2022-05-19`): Ignition config accessible to unprivileged software on VMware; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Active successor to `coreos/butane` (`butane/`, `v2.27.0+`):** Absorbed archived `coreos/butane` (`2026-12-04`) so Ignition natively accepts Butane YAML at boot without a separate CLI conversion step.
* **OCI resource fetching (`#2385`, `oras.land/oras-go/v2 v2.6.2`, `opencontainers/image-spec v1.1.1`):** Fetches provisioning artifacts directly from OCI registries alongside HTTP/TFTP/cloud stores.
* **Atomic initramfs provisioning (`dracut/`, `grub2/`, `systemd/`):** Partitions disks, formats filesystems, writes files, and configures `systemd` units in the initramfs stage on first boot.
* **Multi-cloud metadata providers:** Integrates `aws-sdk-go-v2 v1.47.8`, `Azure/azure-sdk-for-go/sdk/azidentity v1.15.0`, `cloud.google.com/go/compute/metadata v0.10.0`, `containers/libhvee v0.11.0`, `mdlayher/vsock v1.4.0`, and `vmware/vmw-guestinfo`.
* **Schema validation and diagnostics (`validate/`, `coreos/vcontext`):** Reports precise line/column errors for both Ignition JSON and YAML inputs (`gopkg.in/yaml.v3 v3.0.1`).
* **Systemd unit checking (`coreos/go-systemd/v22 v22.7.0`):** Validates embedded unit definitions ahead of disk writes.
* **Atomic file writes (`google/renameio/v2 v2.0.2`):** Reduces partial-write corruption during early-boot config generation.
* **Wide Go dependency graph (`go 1.26.0`):** Pulls AWS, Azure, GCP, VMware, and ORAS SDKs into the provisioning binary.
* **Repository governance and agent files:** Ships `DCO`, `NOTICE`, `OWNERS`, `AGENTS.md`, `.gemini/`, `.opencode/`, `.coderabbit.yaml`, and `Dockerfile.validate`.
* **Historical VMware exposure (`GHSA-hj57-j5cw-2mwp`):** Reminds operators that hypervisor guestinfo channels expose sensitive boot configs unless restricted.
* **Why Sharbh uses it as Interop:** Sharbh operates purely in user-space Rust; **`Ignition`** serves strictly as an optional external immutable Linux first-boot provisioning target (`Interop`).

```mermaid
flowchart LR
    Spec["Butane YAML / Ignition JSON"] --> Ing["coreos/ignition v2.28.0 (butane/)"]
    OCI["OCI / Cloud Metadata / vsock"] --> Ing
    Ing --> Val["validate/ + vcontext + go-systemd"]
    Val --> Boot["dracut / grub2 / systemd First Boot"]
    Sharbh["Sharbh / srx-deploy (Immutable Host Interop)"] --> Spec
```

---

## Release Notes and Feature Evolution

* **`v2.28.0` (`2026-10-15`, `main` `7086719b79` `2026-12-23`, `1,002` stars, `Apache-2.0`):** Continues native Butane integration with `#2385` OCI resource fetching (`oras-go/v2 v2.6.2`) on `main`.
* **2026 consolidation milestone:** `v2.27.0` (`2026-09-01`) introduced native Butane YAML boot support, leading directly to archiving standalone `coreos/butane` on `2026-12-04`; preceded by `v2.26.0` (`2026-02-23`) and `v2.25.1` (`2026-01-08`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** Ignition JSON / Butane YAML specs (`config/`, `validate/`), kernel command-line flags (`ignition.platform.id`, `ignition.config.url`), and `dracut/`/`systemd/` drop-ins.
* **Trust scope:** Executes with root privileges during initramfs first boot; never embed unencrypted production secrets inside public hypervisor metadata channels (`GHSA-hj57-j5cw-2mwp`).
* **Keybindings:** Non-interactive early-boot binary only.

---

## Developer Workflow Analysis

1. **Replace standalone `butane`:** Target **`coreos/ignition >= v2.28.0`** so CI drops the archived transpiler container.
2. **Validate specs in CI:** Run `ignition-validate` against every YAML/JSON boot manifest ahead of host provisioning.
3. **Restrict guestinfo secrets:** Deliver short-lived bootstrap tokens rather than static secrets via VMware or cloud metadata (`GHSA-hj57-j5cw-2mwp` lesson).
4. **Pin OCI resource digests:** Lock `#2385` OCI references by immutable SHA-256 digest rather than mutable tags.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `1,002` stars, `299` forks, `150` open issues, and `17` open PRs on `coreos/ignition` (`Apache-2.0`).
* **First-boot latency & RAM:** `Unmeasured` inside the Sharbh benchmark harness.
* **Dependency scope:** `go 1.26.0` with multi-cloud SDKs (`aws-sdk-go-v2`, Azure SDK, GCP metadata, `oras-go/v2`).

---

## Security Posture, CVEs, and User Pain Points

* **`GHSA-hj57-j5cw-2mwp` `[medium]` (`2022-05-19`, patched):** Ignition configs stored in VMware guestinfo could be read by unprivileged software inside the guest.
* **Missing root `SECURITY.md`:** Lacks a root `SECURITY.md` disclosure file inside `coreos/ignition`.
* **Broad Go SDK footprint:** Bundling AWS, Azure, GCP, VMware, TFTP, and ORAS clients enlarges initramfs binary size and CVE maintenance surface.
* **Root-level blast radius:** Misconfigured disk partitioning or `systemd` units run destructively during first boot.

---

## Architectural Trade-offs and Limitations

* **Single unified YAML/JSON boot tool vs. bloated cloud SDK bundle:** Consolidating `butane/` removes pipeline hops, yet `go.mod` carries heavy multi-cloud dependencies.
* **Fail-fast initramfs design vs. operator recovery:** Aborting boot on syntax errors prevents broken hosts, though debugging requires serial console access.
* **Linux-only early-boot runtime:** Only applicable to CoreOS, Fedora, Flatcar, and OpenShift immutable Linux targets.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`Apache-2.0`**, `1,002` stars, `v2.28.0`, DCO. | Heavy cloud SDK deps in `go.mod`. |
| Native `butane/` + OCI fetching (`#2385`). | No root `SECURITY.md`; historical VMware GHSA. |

| Opportunities | Threats |
| :--- | :--- |
| Single-stage provisioning for Sharbh CI runners. | Unprivileged secret reads on cloud metadata. |
| Digest-pinned OCI resource fetch workflows. | Early-boot breakage blocks unattended fleets. |

* **Strategic takeaway:** Keep **`Ignition`** as an optional external Linux provisioning **`Interop`** target; pair it with `bootc >= v1.17.7` for immutable CI runners without embedding Go SDKs in Sharbh.

---

## Competitive Positioning and TCO

| Dimension | Ignition (`v2.28.0`) | butane (`v0.29.0`) | bootc (`v1.17.7`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`Apache-2.0`** | **`Apache-2.0`** (archived) | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Disqualified`** | **`Interop`** | Core platform |
| Implementation lang | Go (`1.26.0`) | Go (`1.24.0`) | Rust (13 crates) | Pure Rust |
| Primary role | First-boot host provisioner | Retired YAML transpiler | Bootable OCI host manager | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` (runs once) | `Unmeasured` | `profile.thin` `5.8mb` bin | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` **`Apache-2.0`** license; eliminates maintaining separate `butane` CI tooling after `v2.27.0+`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Provisions ephemeral immutable Linux CI nodes reproducibly from declarative YAML/JSON manifests.
* **SRE / operator:** Replaces ad-hoc cloud-init scripts with atomic, fail-fast first-boot disk and `systemd` setup.
* **Security engineer:** Keeps provisioning specs immutable via OCI digest pinning and eliminates static secrets in guestinfo.
* **Switching costs and lock-in:** Moderate — standard YAML/JSON manifests remain readable, yet cloud metadata hooks, `dracut` modules, and disk-partition rules differ from `cloud-init`; churn triggers include large Go initramfs size or metadata-channel secret leaks.

---

## STRIDE Threat Model

| Category | Risk in Ignition (`v2.28.0`) | Mitigation in Sharbh (`srx` / Host Interop) |
| :--- | :--- | :--- |
| **Spoofing** | Forged metadata server supplies rogue config | Pin HTTPS/OCI digests and verify signatures |
| **Tampering** | Mutable OCI resource tag swapped at boot | Require SHA-256 digests on `#2385` OCI refs |
| **Repudiation** | Unversioned YAML hides which config booted | Commit Ignition specs alongside CI run SHA |
| **Information Disclosure** | Guestinfo exposes secrets (`GHSA-hj57-j5cw-2mwp`) | Keep static secrets out of boot configs |
| **Denial of Service** | Invalid config halts unattended node boot | Gate PRs with `ignition-validate` in CI |
| **Elevation of Privilege** | Over-broad `systemd` unit grants root access | Review privileged unit definitions explicitly |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Secret exposed via VMware guestinfo | High | Low | Credential leak inside guest | Metadata audit / GHSA | Rotate secret; move to runtime secret proxy |
| Malformed YAML halts first boot | Medium | Medium | Node fails to join pool | `ignition-validate` CI gate | Fix spec and reprovision node |
| Mutable OCI resource tag changed | High | Low | Unexpected node config | Digest verification mismatch | Pin immutable SHA-256 digest |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo hygiene check | Track CoreOS GitHub advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Fedora CoreOS, OpenShift, Flatcar, and immutable Linux fleet operators. |
| **Positioning & Messaging** | Fail-fast declarative first-boot provisioning with native Butane YAML and OCI support. |
| **Distribution & Acquisition Channels** | Distributed via `coreos/ignition` (`1,002` stars, `299` forks), CoreOS ISOs, and `coreos.github.io/ignition/`. |
| **Pricing, Packaging & Monetization** | Free **`Apache-2.0`** OSS (`$0`); backed by Red Hat CoreOS engineering. |
| **Sales Motion & Adoption Loop** | Built into CoreOS/OpenShift images; absorbing `butane/` (`v2.27.0+`) lowered onboarding friction. |
| **Ecosystem, Partnerships & Moats** | Deep `dracut`, `systemd`, AWS/Azure/GCP, and `oras-go/v2` integration. |
| **Retention, Expansion & Risks** | Strong standard in CoreOS fleets; heavy cloud SDK surface requires ongoing CVE patching. |

### Sharbh Counter-GTM Playbook

* **Zero secrets in boot configs:** Sharbh keeps secrets strictly outside child processes and boot metadata (`GHSA-hj57-j5cw-2mwp`).
* **External host lane only:** Operators may pair `ignition >= v2.28.0` with `bootc` for CI runners without importing Go SDKs into Sharbh.
* **Single-format YAML discipline:** Mirror Ignition's `butane/` merge by accepting canonical YAML natively inside Sharbh configs.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Ignition Effective Today

* Active **`Apache-2.0`** first-boot provisioner (`1,002` stars, `v2.28.0`) that absorbed `coreos/butane` natively (`v2.27.0+`), added OCI resource fetching (`#2385`), and carries DCO governance with `vcontext` validation.

### 2. How Sharbh Outperforms or Uses It

* **Optional immutable host `Interop`:** Serves as the active replacement for archived `coreos/butane` when provisioning Linux CI runner hosts.
* **Stronger secret boundary:** Sharbh refuses to place long-lived credentials into hypervisor guestinfo or boot metadata channels.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Bundling five large cloud/OCI SDK trees into a single early-boot Go binary.
* Passing plaintext secrets through hypervisor guestinfo (`GHSA-hj57-j5cw-2mwp`).
* Missing root `SECURITY.md` disclosure documentation.

---

## Primary Sources

* [coreos/ignition Repository (Apache-2.0)](https://github.com/coreos/ignition)
* [Ignition Official Documentation](https://coreos.github.io/ignition/)
* [GHSA-hj57-j5cw-2mwp Advisory](https://github.com/coreos/ignition/security/advisories/GHSA-hj57-j5cw-2mwp)

---

## Cross-References

* [butane Dossier](../butane/README.md)
* [bootc Dossier](../bootc/README.md)
* [composefs Dossier](../composefs/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)