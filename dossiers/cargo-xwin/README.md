# cargo-xwin

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [rust-cross/cargo-xwin](https://github.com/rust-cross/cargo-xwin)
* **Access & License:** Open-source permissive, **`MIT`** verified directly from root `LICENSE` (messense + Jake Shadle `xwin` dual-attribution `MIT`; GitHub API reports `NOASSERTION`)
* **Language / Stack:** **Rust** (`edition = "2024"`, `rust-version = "1.89"`) Windows MSVC cross-compiler wrapper (`ureq 3.0.12` + `rustls`, `cab 0.6`, `msi 0.11`, `sha2 0.11`, `zip 9.9.0`, `xz2 0.1.7`, `cargo-options 0.8.1`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **cargo-xwin** (`rust-cross/cargo-xwin`, redirect alias `messense/cargo-xwin`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `rust-cross/cargo-xwin` | SPDX `MIT` | release `v0.25.0` | stars `690` | pushed `2026-12-26` | verified `2027-01-01` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | Ships `cargo xwin` (`build`, `run`, `check`, `test`, `clippy`, `rustc`) cross-compiling to Windows MSVC from Linux/macOS. |
| **TUI** | None | Non-interactive terminal progress bars (`indicatif 0.18.3`) only. |
| **Desktop GUI** | None | No bundled desktop UI. |
| **IDE** | None | No bundled IDE plugin. |
| **Web** | None | No web console. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `690` stars, `57` forks, `0` open issues, and `0` open PRs on `rust-cross/cargo-xwin` (`main` branch, HEAD `356a30a896` committed and pushed `2026-12-26`, `#252 --xwin-manifest`; redirect alias `messense/cargo-xwin`).
* **Verified releases:** Latest **`v0.25.0`** (`2026-12-13`), after `v0.24.2` (`2026-11-26`), `v0.24.1` (`2026-11-22`), and `v0.23.1` (`2026-08-13`).
* **Live Security Advisories (`0`, verified `2027-01-01`):** Zero active GitHub Security Advisories published; **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Zero-Windows-host MSVC cross-compilation:** Downloads Microsoft CRT/Windows SDK packages (`cab 0.6`, `msi 0.11`, `zip 9.9.0`) and drives `lld-link`/`clang-cl` from Linux or macOS runners.
* **Verified `MIT` license (`LICENSE`):** GitHub API returns `NOASSERTION` due to combined messense + Jake Shadle (`xwin`) `MIT` notices; direct inspection confirms pure **`MIT`**.
* **Microsoft EULA boundary:** While `cargo-xwin` itself is **`MIT`**, downloaded Windows SDK and CRT blobs remain governed strictly by Microsoft's proprietary EULA — never redistribute cached SDK artifacts.
* **Offline manifest pinning (`#252`, `--xwin-manifest`):** Added `2026-12-26` on `main`, enabling air-gapped or reproducible CI channel manifest loading from a local file.
* **Modern Rust baseline (`edition = "2024"`, `rust-version = "1.89"`):** Ships clean, modern dependencies (`ureq 3.0.12`, `sha2 0.11`, `fs-err 3.0.0`, `camino 1.0`, `cargo-config2 0.1.4`).
* **Rustls-first TLS defaults (`default = ["rustls-tls", "xz2/static"]`):** Uses `ureq/rustls` and `ureq/platform-verifier` instead of system OpenSSL, keeping cross-platform builds clean.
* **Cryptographic archive checks (`sha2 0.11`):** Verifies downloaded Microsoft SDK payloads before extracting CAB/MSI archives.
* **Zero-backlog hygiene (`0` open issues, `0` open PRs):** Exceptionally tight maintenance under `rust-cross` alongside `cargo-zigbuild` (`AGENTS.md`, `CLAUDE.md`, `.agents/`).
* **Cross-packaging alignment (`cargo-binstall`):** Ships GitHub Release tarballs for straightforward CI installation.
* **Complement to `cargo-zigbuild`:** Pairs `cargo-zigbuild` (Linux glibc/musl targets) with `cargo-xwin` (Windows MSVC targets) for multi-OS release matrices.
* **Why Sharbh uses it as Interop:** Sharbh builds Windows release binaries alongside macOS/Linux; **`cargo-xwin`** serves strictly as an optional external release-CI **`Interop`** cross-builder.

```mermaid
flowchart LR
    Src["Rust Crate (macOS / Linux Host)"] --> CX["cargo xwin build (v0.25.0)"]
    CX --> DL["ureq 3.0.12 (rustls) + sha2 0.11 + --xwin-manifest"]
    DL --> SDK["Cached Windows CRT / SDK (MS EULA)"]
    SDK --> Link["clang-cl / lld-link MSVC Target"]
    Link --> Bin["Windows .exe Artifact"]
    Sharbh["Sharbh / srx-release (Cross-Build Interop)"] --> CX
```

---

## Release Notes and Feature Evolution

* **`v0.25.0` (`2026-12-13`, `main` `356a30a896` `2026-12-26`, `690` stars, `MIT`):** Active release followed immediately by `#252` adding `--xwin-manifest` for deterministic local manifest files.
* **Late-2026 cadence:** Followed `v0.24.2` (`2026-11-26`), `v0.24.1` (`2026-11-22`), and `v0.23.1` (`2026-08-13`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** CLI flags (`--xwin-manifest`, `--xwin-version`, `--xwin-arch`, `--xwin-sdk-version`), `XWIN_*` env vars, and `dirs 7.0.0` SDK cache directories.
* **Trust scope:** Downloads external Microsoft SDK CAB/MSI archives verified by `sha2 0.11`; keep cached SDK blobs private to CI runners per Microsoft EULA.
* **Keybindings:** Non-interactive CLI tool only.

---

## Developer Workflow Analysis

1. **Pin SDK manifests (`#252`):** Use `--xwin-manifest` once available in a tagged release to make Windows CI cross-builds deterministic and offline-friendly.
2. **Respect Microsoft SDK EULA:** Cache CRT/SDK archives strictly inside private CI storage; never publish them inside Sharbh source repos or public OCI layers.
3. **Pair with `cargo-zigbuild`:** Use `cargo-zigbuild` for Linux targets and `cargo-xwin` for `x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`.
4. **Keep `rustls-tls` default:** Avoid opting into `native-tls` unless corporate proxy policies mandate OS TLS libraries.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `690` stars, `57` forks, `0` open issues, and `0` open PRs on `rust-cross/cargo-xwin` (alias `messense/cargo-xwin`).
* **SDK download size & cross-compile time:** `Unmeasured` inside the Sharbh benchmark harness.
* **Rust baseline:** `edition = "2024"`, `rust-version = "1.89"`, `rustls` default.

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2027-01-01`):** Zero active GHSAs; verifies downloaded payloads with `sha2 0.11`; **no root `SECURITY.md`**.
* **Automated `NOASSERTION` license trap:** Dual-attribution `MIT` `LICENSE` confuses GitHub's SPDX detector; direct inspection resolves it cleanly.
* **Proprietary EULA on downloaded SDKs:** Teams occasionally accidentally redistribute cached CRT/SDK files inside public Docker images.
* **Network-dependent first run:** Requires outbound HTTPS to Microsoft CDNs unless pre-populated via `--xwin-manifest` (`#252`).

---

## Architectural Trade-offs and Limitations

* **Fast Linux-to-MSVC cross-builds vs. native Windows testing:** Saves expensive Windows CI minutes for compilation, yet runtime tests still need real Windows runners.
* **`rustls` default vs. corporate proxy CAs:** Uses `platform-verifier` cleanly, reducing OpenSSL issues while still tracking proxy root stores.
* **External `clang-cl` / `lld-link` prerequisite:** Requires LLVM host binaries installed alongside `cargo-xwin`.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`** verified, `0` GHSAs, `0` issues / `0` PRs. | Downloaded MS SDK carries proprietary EULA. |
| `edition = "2024"`, `rustls`, `#252 --xwin-manifest`. | Needs `clang-cl`/`lld-link`; no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Cuts costly Windows CI compilation minutes. | Accidental redistribution of cached MS SDK blobs. |
| Pairs smoothly with `cargo-zigbuild` in releases. | Microsoft CDN URL or manifest format shifts. |

* **Strategic takeaway:** Keep **`cargo-xwin`** strictly as an optional release-CI **`Interop`** cross-builder; verify Windows runtime tests on native Windows runners.

---

## Competitive Positioning and TCO

| Dimension | cargo-xwin (`v0.25.0`) | cargo-msrv (`v0.20.0-beta.7`) | cargo-tarpaulin (`0.39.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** (MS SDK EULA) | **`Apache-2.0`** and **`MIT`** | **`Apache-2.0`** and **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2024"`, `1.89`) | Rust (9 crates, `1.97`) | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | Windows MSVC cross-builder | MSRV finder & verifier | Code coverage runner | Local-first ADE |
| Open issues / PRs | `0` / `0` | `91` / `12` | `38` / `7` | N/A |

* **Operational TCO:** `$0` **`MIT`** tool; lowers CI runner spend by compiling Windows MSVC artifacts on cheaper Linux hosts.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Cross-compiles `x86_64` and `aarch64` Windows MSVC binaries directly on Linux release runners.
* **SRE / operator:** Locks deterministic Windows SDK versions locally via `--xwin-manifest` (`#252`) to prevent surprise CDN breakage.
* **Developer:** Type-checks `cfg(windows)` code paths rapidly from macOS or Linux laptops before pushing PRs.
* **Security engineer:** Keeps proprietary Microsoft SDK caches isolated while verifying `sha2 0.11` archive digests.
* **Switching costs and lock-in:** Low — emits standard Windows MSVC binaries identical to native `cargo build`; migration friction stays small, and churn triggers include MS CDN format changes or EULA restrictions inside air-gapped networks.

---

## STRIDE Threat Model

| Category | Risk in cargo-xwin (`v0.25.0`) | Mitigation in Sharbh (`srx` / Release CI) |
| :--- | :--- | :--- |
| **Spoofing** | MITM swaps Windows SDK CAB/MSI download | `ureq/rustls` + `sha2 0.11` digest check |
| **Tampering** | Mutated channel manifest breaks build | Pin local file via `--xwin-manifest` (`#252`) |
| **Repudiation** | Unrecorded SDK version masks ABI shift | Pin `--xwin-sdk-version` in CI YAML |
| **Information Disclosure** | Public image leaks MS SDK cache | Keep SDK cache strictly runner-local |
| **Denial of Service** | MS CDN outage halts release builds | Cache verified SDK archives privately |
| **Elevation of Privilege** | Crafted CAB/MSI exploits parser | Only fetch from official HTTPS MS endpoints |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Publicly redistributing MS SDK cache | High | Low | EULA compliance violation | Image/repo scan | Remove cache; keep runner-local |
| Missing `clang-cl` / `lld-link` | Low | Medium | Failed cross-link | CLI error | Install LLVM toolchain in CI |
| Microsoft CDN manifest change | Low | Medium | Failed SDK download | Fetch error | Pin `--xwin-manifest` (`#252`) |
| Missing root `SECURITY.md` | Low | Low | Slower disclosure routing | Repo check | Monitor `rust-cross` advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Cross-platform Rust teams shipping Windows MSVC binaries from Linux/macOS CI. |
| **Positioning & Messaging** | Zero-friction Windows MSVC cross-compilation for Cargo powered by `xwin` and `rustls`. |
| **Distribution & Acquisition Channels** | Distributed via `rust-cross/cargo-xwin` (`690` stars, alias `messense/cargo-xwin`), crates.io (`v0.25.0`), and `cargo-binstall`. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); MS SDK payloads under Microsoft EULA. |
| **Sales Motion & Adoption Loop** | Adopted naturally with `cargo-zigbuild` and `maturin` in multi-OS GitHub Actions matrices. |
| **Ecosystem, Partnerships & Moats** | Clean `rust-cross` stewardship, zero backlog (`0` issues, `0` PRs), `#252 --xwin-manifest`. |
| **Retention, Expansion & Risks** | Strong utility; native Windows tests remain necessary alongside cross-compiled builds. |

### Sharbh Counter-GTM Playbook

* **Compile cross-platform, test native:** Cross-build Windows MSVC fast with `cargo-xwin`, then run `srx` integration tests on native Windows CI.
* **Strict EULA hygiene:** Block MS SDK/CRT cache folders from ever entering Sharbh Git history or public containers.
* **Verify dual-attribution `LICENSE`:** Track `messense/cargo-xwin` -> `rust-cross/cargo-xwin` inside `dossiers/sources.md`.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes cargo-xwin Effective Today

* Clean **`MIT`** Rust `edition = "2024"` tool (`690` stars, `v0.25.0`, `0` GHSAs, `0` issues / `0` PRs) with `rustls` defaults, `sha2 0.11` archive checks, and `#252 --xwin-manifest` support.

### 2. How Sharbh Outperforms or Uses It

* **Release-CI cross-build `Interop`:** Cuts Windows build latency without adding any runtime dependency to `srxd`.
* **Compliance discipline:** Enforces strict separation between **`MIT`** `cargo-xwin` code and proprietary Microsoft SDK download caches.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* GitHub `NOASSERTION` ambiguity from concatenated `MIT` copyright blocks.
* Missing root `SECURITY.md` disclosure file and external CDN coupling ahead of `--xwin-manifest`.

---

## Primary Sources

* [rust-cross/cargo-xwin Repository (MIT)](https://github.com/rust-cross/cargo-xwin)
* [cargo-xwin Root `LICENSE` (MIT)](https://github.com/rust-cross/cargo-xwin/blob/main/LICENSE)
* [cargo-xwin `v0.25.0` Release Notes](https://github.com/rust-cross/cargo-xwin/releases/tag/v0.25.0)

---

## Cross-References

* [cargo-zigbuild Dossier](../cargo-zigbuild/README.md)
* [maturin Dossier](../maturin/README.md)
* [cargo-dist Dossier](../cargo-dist/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)