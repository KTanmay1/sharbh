# First-Party Clean-Room Rewrite Boundary and Composite Surface Ratchet

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Draft (Review Findings Resolved; Reconciled to `origin/main`)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Review Report](./audit.md) | [Core Principles](../principles/README.md) | [P-01 Clean-Room](../principles/cleanroom.md) | [P-06 Empiricism](../principles/empiricism.md) | [P-12 Toolkit](../principles/toolkit.md) | [Sovereignty Defense](./sovereignty.md) | [Business Model](./business.md) | [Room A Corpus](./labs.md) | [ADR Index](../adr/README.md) | [Shulni](https://github.com/Tantrh/shulni) | [Prangri](https://github.com/Tantrh/prangri) | [Mandrh](https://github.com/Tantrh/mandrh)

---

## Overview

This design defines an amendment to [P-01](../principles/cleanroom.md) and a cross-repository CI ratchet across the four Sharbh Vyuha repositories: `Sharbh`, [Shulni](https://github.com/Tantrh/shulni), [Prangri](https://github.com/Tantrh/prangri), and [Mandrh](https://github.com/Tantrh/mandrh).

After Stage 1 ratification, the design blocks all net-new `Zone 2` copied or vendored executable code. It classifies external linked dependencies under five `ExitClass` lanes (`RoiRewrite`, `DisposableShim`, `Engine`, `Custody`, `OsAbi`). It introduces a multi-metric Composite Surface Ratchet across every Cargo manifest in all four repositories instead of a single direct crate count.

Stage 0 splits into three independent pull requests (`0a` repo-local hygiene, `0b` `mandrh` submodule migration — already landed on `origin/main`, and `0c` blocking `cargo-deny` coverage). Stage 1 then ratifies `adr/NNNN-rewrite.md` (next sequential slot, `ADR-0052+`) and enables `.srx/ratchet.toml` checks.

### Document Scope Split

| Document or Repository | Single-Source Scope |
| :--- | :--- |
| `design/rewrite.md` (this document) | Formal EGM design for the `Zone 2` code ban, `ExitClass` taxonomy, Composite Surface Ratchet, and Stage 0/1 rollout. |
| [principles/cleanroom.md](../principles/cleanroom.md) (`P-01`) | Short constitution (under `80` lines) covering licensing, SPDX hygiene, `unsafe` limits, `Zone 2` bans, and trait seams. |
| `adr/NNNN-rewrite.md` (Stage 1 ADR, `ADR-0052+`) | Normative choice, TOML config exception, `ADR-0019` `5 -> 6` submodule update, `ExitClass` rules, and `DEFERRED.md` links. |
| [design/sovereignty.md](./sovereignty.md) | Licensing (`Apache-2.0`), DCO 1.1, `REUSE.toml`, trademark policy, and cold backup custody. |
| [design/business.md](./business.md) | Commercial boundary and strategic frameworks (`SWOT`, `TCO`, `JTBD`, `GTM`). |
| [design/labs.md](./labs.md) | External Room A reference corpus (`SharbhLabs`) and zero-code-reuse wall. |
| [design/recast.md](./recast.md) | Two-phase Room A/B `/recast` workflow, offline `srx-flow recast verify` airlock checks, and `plan/recast/<key>/` handoff to `/ship`. |

### Cold-Reader Glossary

| Term | Meaning |
| :--- | :--- |
| `Sharbh Vyuha` | Four architectural repositories: `Sharbh` (ADE), `Shulni` (`.sn` language), `Prangri` (GUI toolkit), and `Mandrh` (OS substrate). |
| `Trika` | Three-repository subset (`Sharbh`, `Shulni`, `Prangri`). Use `Trika` as the single canonical term (replaces `Trinity`). |
| `Tantrh` org | Active GitHub organization (`11` public repositories): four Vyuha repositories plus `gateway`, `hub`, `catalog`, `cagebench`, `.github`, `homebrew-tap`, and `scoop-bucket`. |
| `SharbhDev` | Legacy GitHub organization alias seen in earlier drafts; canonical URLs on `origin/main` use `Tantrh`. |
| `Track A` / `Track B` | Pure-Rust `Sharbh` ADE runtime (`Track A`) vs. excluded `Shulni` and `Prangri` wings (`Track B`, [ADR-0009](../adr/0009-shulini.md)). |
| `Zone 1` / `Zone 2` | First-party clean-room code (`Zone 1`) vs. in-repo copied, vendored, or source-adapted third-party executable code (`Zone 2`). |
| `ExitClass` | Dependency lifecycle label (`RoiRewrite`, `DisposableShim`, `Engine`, `Custody`, `OsAbi`). Replaces bare `Tier 1/2/3`. |
| `Bucket D` | Deterministic checks (compilers, tests, SMT) that probabilistic LLM checks never override. |
| `StranglerSeam` | Renderer-agnostic trait boundary in `srx-kit` that isolates UI hosts ([P-12](../principles/toolkit.md)). |
| `Substrate-K` (`MN-3`) | Planned native hypervisor substrate in [Mandrh](https://github.com/Tantrh/mandrh). |
| `Wycheproof` | Public cryptographic test-vector suite for edge-case signature, AEAD, and key-exchange checks. |
| `M-01` | Two-phase precedence rule in [principles/README.md](../principles/README.md): synthesize at design time, `Rank 1 > 2 > 3 > 4` at runtime. |

---

## The Problem

Inspection of the Sharbh repository and its three sibling Vyuha repositories identified six defects:

1. **Unratcheted dependency growth and un-scanned manifests:** No CI gate caps transitive crate count, native C/`build.rs` code, binary size, or compile time. `vendor/gpui_platform_apple/Cargo.toml:99-118` enables `15` `image` features (`14` codecs plus `rayon`) while root `Cargo.toml` enables `3`. Root `Cargo.toml:49-74` lists `25` `exclude` entries (`17` first-party `tools/srx-*` crates, `5` submodules, `2` `vendor/*` crates, and `fuzz`). Only `srx-pqc-sys` receives `cargo-deny` in `.github/workflows/ci.yml:532`; `16` excluded `tools/srx-*` crates, both `vendor/*` crates, and `fuzz` lack coverage. `.github/workflows/ci.yml:541` sets `continue-on-error: true` at the job level on `track-b-sn`, and `ci.yml:922-925` passes `run_cargo_deny: false` to `reusable-provenance.yml`.
2. **`Zone 2` masking risk and misclassified static data:** `REUSE.toml` applies `precedence = "override"` (`Apache-2.0`) to `crates/**`, so deleting a `Zone 2` override lets `reuse lint` pass while masking third-party copyright. All `20` static third-party `MIT` palettes in `brand/community/*.toml` (including `monokai.toml`) sit beside code without clear Class 3 labels. `prangri/NOTICE:8` and `prangri/REUSE.toml:23-27` already flag `Lucide` `ISC` inline SVG paths in `crates/pn-site`, and `crates/srx-editor/src/{diff,tokens}.rs:1-2` already carry `RSCode` `Apache-2.0` headers; neither has a ratchet entry.
3. **Constitutional precedence and taxonomy collisions:** Under `M-01`, `Rank 1` (`P-01`) overrides `Rank 2` (`P-06`) and `Rank 3` (`P-12`) at runtime. Mandate-driven rewrites of `vendor/gpui_platform_apple` or `vendor/zed-font-kit` violate `P-12` because `crates/srx-ui/Cargo.toml:41-43` enables `gpui_platform` feature `font-kit` and `vendor/gpui_platform_apple/src/text_system.rs:25-33` calls `font_kit` directly. The `Foundation` tier mixes permanent Open Protocol Standards (`MCP`, `ACP`, `LSP`, `DAP`, `SCIP`, `OTLP`, `SARIF`, `WASI`, `Git`, `OCI`) with replaceable crates.
4. **Missing safety contracts for crypto, OS ABIs, and engines:** Formal proofs (`Kani`, `Verus`, `Lean 4`) do not prove constant-time execution or prevent LLVM optimizer elision. [ADR-0010](../adr/0010-pqc.md) requires external audit qualification before replacing audited PQC kernels, and applies `-fno-lto` strictly to the excluded `srx-pqc-sys` archive (Cargo cannot disable LTO per dependency inside `[profile.dist]`). Rust cannot replace `libc` or `windows-sys` without `unsafe` or unstable OS syscall ABIs. Any solo rewrite of `rusqlite`/SQLite (`65` kernel tables in `KERNEL_V7_DDL`), `tokio`, `wasmtime`, or `tree-sitter` lacks golden corpus tests, rollback flags, `CycloneDX 1.6` tags, and CI fuzz targets to replace RustSec coverage.
5. **Live cross-repository and metadata drift:** `deny.toml` lacks `[bans]` entries for `mn-vmm`, `mn-init`, `mn-sim`, `mn-attest`, and `mn-cli`. `tools/srx-flagship/Cargo.toml` and `tools/srx-island/Cargo.toml` retain non-ASCII `☠` in `authors`, and `tools/srx-island/Cargo.toml` sets `rust_2018_idioms = "warn"`. `principles/cleanroom.md` and `adr/README.md` hold stale counts and paths (`vendor/PROVENANCE.yaml:27` already documents `dirs`/`option-ext` for frozen `vendor/zed-font-kit`). Sibling `shulni` retains `allow-git = ["https://github.com/Tantrh/prangri"]` and `crates/sn-site/Cargo.toml:20` (`pn-web`). Sibling `prangri` omits `authors` in root `Cargo.toml`, sets `rust_2018_idioms = "warn"`, retains non-ASCII `☠` in `pn-xtask`, omits `Jatasra` in `pn-site`, and omits `allow-git = []` in `prangri/deny.toml`.
6. **Zero pure-Rust ratchet enforcement:** `tools/srx-xtask/Cargo.toml` declares zero dependencies. `tools/srx-xtask/src/validate.rs` lacks `allow-git = []`, canonical `repo_root` path containment, transitive crate checks, and `REUSE.toml` base-ref diffs. `Tantrh/.github` `reusable-provenance.yml` does not run a shared ratchet across all four Vyuha repositories.

---

## Goals

* **G-1 (Net-new `Zone 2` code ban):** Block all net-new `Zone 2` copied or vendored executable code across all four Vyuha repositories upon Stage 1 ratification. Keep `Apache-2.0` Section 4(b)/4(d) attribution on existing files.
* **G-2 (Clean `ExitClass` and asset taxonomy):** Replace bare `Tier 1/2/3` with five `ExitClass` labels (`RoiRewrite`, `DisposableShim`, `Engine`, `Custody`, `OsAbi`). Separate permanent Open Protocol Standards from third-party crates. Classify all `20` third-party `MIT` palettes in `brand/community/*.toml` as Class 3 data assets and preserve external binaries in Class 3.
* **G-3 (Split static and dynamic ratchet):** Enforce deterministic `[static_graph]` ceilings (`transitive_crates`, `native_build_crates`, `zone2_code_paths`, `allow_git_empty`, canonical `repo_root` containment, `VERSION >= sunset_version`) offline in `validate` and PR CI across every Cargo manifest. Track `[dynamic_artifact]` budgets (`shipped_binary_kib`, `cold_compile_secs`, `srxd_idle_rss_mib`) in dedicated release/nightly CI jobs. Auto-pass swaps that do not raise `transitive_crates` or `native_build_crates` and add zero `zone2_code_paths` entries.
* **G-4 (Accurate `Zone 2` disposition):** Freeze both `vendor/gpui_platform_apple` and `vendor/zed-font-kit` under `ExitClass::DisposableShim` ([P-12](../principles/toolkit.md)). Trim `image` features in `vendor/gpui_platform_apple/Cargo.toml` from `15` (`14` codecs plus `rayon`) to `["jpeg", "png", "webp"]` only after verifying zero callers of the dropped `12` features (post-Phase A of [design/canvas.md](./canvas.md)). Keep `crates/srx-editor/src/{diff,tokens}.rs` attributed until a cold-context rewrite finishes from a textbook spec and `proptest` oracle. Replace `Lucide` `ISC` inline SVG paths in `prangri/crates/pn-site`.
* **G-5 (Decoupled Stage 0 rollout):** Land Stage `0a` (repo-local hygiene, `mn-*` link bans, plain-ASCII `authors`, doc counts, first-party `sn-site` module replacing `pn-web`, `pn-site` SVG cleanup) and Stage `0c` (standalone blocking `cargo-deny` job with `run_cargo_deny` fixed and `K-INV-15` feature split) before Stage 1 ratification. Stage `0b` (`mandrh` `.gitmodules` migration) is already complete on `origin/main`.
* **G-6 (Bounded `P-01` amendment):** Keep `principles/cleanroom.md` at `80` lines or fewer (currently `72`). Add a 2–3 line clause banning net-new `Zone 2` code and stating that SPDX, license, and `unsafe` breaches still veto unconditionally, while only rewrite timing defers to `P-06` and `P-12`. Keep replacements inside existing crates unless an ADR amends the `44`-crate workspace-member freeze.
* **G-7 (`Custody`, `OsAbi`, and `Engine` safety):** Enforce `ADR-0010` archive rules (`-fno-lto`, `objdump` checks on `srx-pqc-sys`), pinned offline builds, hybrid combiners, and dual-oracle fuzz tests for `ExitClass::Custody`. Keep `libc`, `windows-sys`, and `/dev/kvm` under permanent `ExitClass::OsAbi`. Require the 5-part swap gate for any `P-06`-triggered `ExitClass::Engine` replacement.

---

## Non-Goals

* Do not mandate solo rewrites of audited crypto/TLS kernels without external audit, formal proofs, and `Wycheproof`/ACVP vectors.
* Do not mandate rewrites of `libc`, `windows-sys`, or `/dev/kvm` OS/kernel ABI boundaries.
* Do not delete `vendor/zed-font-kit/` or rewrite `vendor/gpui_platform_apple` outside `P-12`'s four-step escalation ladder.
* Do not rewrite or relicense the `20` static third-party `MIT` color palettes in `brand/community/*.toml` (including `monokai.toml`).
* Do not rewrite `rusqlite`/SQLite, `tokio`, `wasmtime`, `tree-sitter`, or `cedar-policy` on a fixed schedule without `P-06` triggers and swap gates.
* Do not strip `NOTICE` or `REUSE.toml` attribution from read-contaminated solo rewrites.
* Do not add concrete file lists, TOML schemas, or `Mandrh` milestone IDs (`MN-3`) inside `principles/cleanroom.md`.
* Do not duplicate all six strategic frameworks (`SWOT`, `TCO`, `JTBD`, `GTM`, full `STRIDE`/`FMEA`) inside this amendment doc; link [sovereignty.md](./sovereignty.md) and [business.md](./business.md).
* Do not build a `transition_rollback` ratchet profile before the first `Engine` swap ADR opens.
* Do not modify production code during this design draft.

---

## Locked Design Decisions

* **`OQ-R1` (Closed — Option A with TOML simplification):** Use one minimal zero-dependency TOML reader in `tools/srx-xtask/src/ratchet.rs` over `.srx/ratchet.toml` (explicit ADR exception to the YAML preference, matching `Cargo.toml`, `deny.toml`, `REUSE.toml`, `about.toml`, and `.srx/ste-glossary.toml`) plus a minimal JSON reader over `cargo metadata --format-version 1 --offline --locked`. Reuse existing library helpers `package::run_cmd_bounded` (`16 MiB` cap), `dispatch::read_regular_utf8_capped`, and `release::parse_semver`.
* **`M-03` (Closed — First-party `sn-site` module):** Replace the `pn-web` git dependency in `shulni/crates/sn-site/Cargo.toml:20` with a small first-party `sn-site` module so `shulni/deny.toml` enforces `allow-git = []` and `sn-site` stays standalone.
* **`OQ-R2` (Closed — Sequential ADR slot `adr/NNNN-rewrite.md`):** On `origin/main`, `ADR-0001` through `ADR-0051` already exist (`ADR-0033` covers `Mandrh OS Substrate`, `ADR-0040` covers `convergence`, `ADR-0050` covers `RFC-H1C`, `ADR-0051` covers chrome governance). Allocate the next sequential slot (`ADR-0052+`) when Stage 1 lands.
* **`OQ-R3` (Closed — Stage `0b` complete on `origin/main`):** `.gitmodules`, root `Cargo.toml` `exclude`, `tools/srx-xtask/src/validate.rs` (`ALLOWED_SUBMODULES`, `ZERO_ENTITLEMENT_SUBMODULES`, `SELF_VALIDATOR_RELPATHS`), and `tools/srx-docgen/src/check.rs` (`SKIP_DIRS`) already include `mandrh` under `https://github.com/Tantrh/mandrh.git`. `check_vyuha_nx_parity` stays deferred because `mandrh/crates/mn-site/assets/nx.css` diverges from `tools/srx-site`.
* **`OQ-R4` (Closed — Keep `monokai.toml` as Class 3 `MIT`):** Retain `brand/community/monokai.toml` as Class 3 `MIT` alongside the other `19` community palettes (`20` Class 3 `MIT` palettes total; zero relicensing churn).

## Open Questions

None. All prior open questions (`OQ-R1` through `OQ-R4` and `M-03`) are closed in `Locked Design Decisions`.

---

## Critical User Journeys (CUJs)

### CUJ 1: Contributor Adds or Deletes a `Zone 2` Entry

* **Given:** A contributor opens a pull request in any of the four Vyuha repositories.
* **When:** The contributor deletes a `Zone 2` annotation from `REUSE.toml` without updating `.srx/ratchet.toml`, or removes a path from `zone2_code_paths` without an accepted ADR reference.
* **Then:** `reuse lint` fails natively (because `crates/**` uses `precedence = "closest"`), and `ratchet check` fails on the base-ref `zone2_code_paths` diff.

### CUJ 2: Contributor Changes Dependencies Across Any Manifest

* **Given:** A pull request edits a root, excluded, `vendor/*`, `fuzz`, `srx-pqc-sys`, or standalone `*-site` `Cargo.toml`.
* **When:** PR CI runs `cargo xtask ratchet check --base <base-sha>`.
* **Then:** A swap that keeps `transitive_crates` and `native_build_crates` at or below the base-ref ceiling with zero new `zone2_code_paths` passes without an ADR. Any increase fails unless an accepted ADR in `[[allow_increases]]` sets a `sunset_version`.

### CUJ 3: Maintainer Cleans Low-Risk Debt Without Violating `P-12`

* **Given:** `vendor/gpui_platform_apple` and `vendor/zed-font-kit` stay frozen under `ExitClass::DisposableShim`, and `prangri/crates/pn-site` holds attributed `Lucide` `ISC` inline SVG paths.
* **When:** The maintainer confirms zero callers for the `12` unused `image` features and trims them, replaces `pn-site` `ISC` SVG paths with `srx-icons` exports, and replaces `sn-site`'s `pn-web` git dependency with a first-party module.
* **Then:** Binary size, compile time, `Zone 2` code count, and `allow-git` exceptions drop without breaking `gpui` or altering the `20` Class 3 palettes.

### CUJ 4: Maintainer Executes a `P-06`-Triggered Engine Swap

* **Given:** A falsifiable `P-06` trigger fires for an `ExitClass::Engine` crate (soundness CVE, abandonment, or license flip).
* **When:** The maintainer implements a trait-wrapped replacement inside an existing crate.
* **Then:** Golden corpus tests (byte-for-byte), schema version bump with read-only legacy adapter, CI fuzz target, `CycloneDX 1.6` component tag, and a one-release rollback flag all pass before deleting the outgoing crate.

### CUJ 5: Auditor Checks Four-Repo Sovereignty Parity

* **Given:** Stage `0a`–`0c` and Stage 1 have landed across all four Vyuha repositories.
* **When:** An auditor runs `cargo xtask validate` and `Tantrh/.github` `reusable-provenance.yml`.
* **Then:** All manifests pass blocking `cargo deny --all-features check` (preserving `srx-ui`'s `K-INV-15` split) and `ratchet check`, zero `allow-git` entries remain, and `ExitClass::Custody` entries match `ADR-0010` offline hashes.

---

## Technical Plan (Architecture)

```mermaid
flowchart TD
    Repos["4 Vyuha Repos (Sharbh, Shulni, Prangri, Mandrh)"] --> TOML[".srx/ratchet.toml (Static Ceilings + Overrides)"]
    Meta["cargo metadata --offline + REUSE.toml + deny.toml"] --> Checker["tools/srx-xtask/src/ratchet.rs"]
    Base["git show base-sha:.srx/ratchet.toml"] --> Checker
    TOML --> Checker
    CI["Tantrh/.github reusable-provenance.yml (SHA-Pinned)"] --> Checker
    Checker --> SG["static_graph (PR CI + validate)"]
    CI --> DA["dynamic_artifact (Release/Nightly CI)"]
    TOML -. "Classifies" .-> Lanes["RoiRewrite | DisposableShim | Engine | Custody | OsAbi"]
    Repos -. "Outside Code Ratchet" .-> C3["Class 3 (Binaries, Palettes, Unicode, Weights)"]
    Repos -. "Out-of-Process Wall" .-> C4["Class 4 Interop (Firecracker, Cloud Hypervisor, cvc5, git)"]
```

### 1. Constitutional Boundary, Verdict Symmetry, and Artifact Classes

* **Minimal `P-01` edit:** Keep [principles/cleanroom.md](../principles/cleanroom.md) at `80` lines or fewer (currently `72`). Add a 2–3 line clause banning net-new `Zone 2` executable code and clarifying that `P-01` still vetoes SPDX, license, and `unsafe` breaches unconditionally; only *clean-room rewrite timing* defers to `P-06` and `P-12`. Add `P-01 vs. P-06`, `P-01 vs. P-07`, and updated `P-01 vs. P-12` rows to [principles/README.md](../principles/README.md).
* **Symmetric verdict taxonomy:** Keep `Supersede`, `Foundation`, `Interop`, and `Disqualified` unchanged across all dossiers (`460`–`824` tracked via `srx-docgen`) and `srx-docgen`. Split **Open Protocol Standards** (`MCP`, `ACP`, `LSP`, `DAP`, `SCIP`, `OTLP`, `SARIF`, `WASI`, `Git`, `OCI` — permanent baselines) from **Third-Party Crate Implementations**. Attach `ExitClass` overrides only in `.srx/ratchet.toml` (everything else defaults to `RoiRewrite`).
* **Four-artifact-class mapping (preserving `P-01` §1):**
  * *Class 1 (linked Cargo graphs):* Subject to `Zone 2` code ban and Composite Surface Ratchet.
  * *Class 2 (native C-ABI and shared libraries, incl. `vendor/` patches):* Subject to `Zone 2` code ban and ratchet.
  * *Class 3 (external binaries, weights, dictionaries, Unicode tables, and `20` third-party `MIT` palettes):* Exempt from code-rewrite caps; retain SPDX attribution.
  * *Class 4 (out-of-process `Interop`):* `Firecracker`, `Cloud Hypervisor`, `dm-crypt`, `cvc5`, `git` CLI, and `bwrap`. Excluded from Cargo graphs. (`/dev/kvm` is an in-kernel OS ABI under `ExitClass::OsAbi`.)
* **Trait-wrapping carve-out:** Require first-party traits around replaceable runtime, storage, parser, UI, and transport crates. Exempt derive, wire-format, bitflag, and test utilities (`serde`, `thiserror`, `bitflags`, `proptest`).

### 2. `ExitClass` Contracts and `Zone 2` Dispositions

| `ExitClass` | Scope | Policy and Exit Gate |
| :--- | :--- | :--- |
| `RoiRewrite` (default) | Pure-Rust utilities, small parsers, HTTP glue, replaceable adapters | Qualitative priority: (1) active CVE or native C-ABI exposure, (2) upstream churn, (3) rewrite effort. Keep replacements inside existing crates unless an ADR amends the `44`-crate freeze. |
| `DisposableShim` | `vendor/gpui_platform_apple`, `vendor/zed-font-kit` | Keep both frozen behind `StranglerSeam` ([P-12](../principles/toolkit.md)). Trim `image` features (`14` codecs plus `rayon`) to `["jpeg", "png", "webp"]` only after caller verification (post-Phase A of [canvas.md](./canvas.md)). Retire when upstream drops `MPL-2.0` `cbindgen` or `P-12` Step 4 triggers. |
| `Engine` | `rusqlite`/SQLite, `tokio`, `wasmtime`, `tree-sitter`, `cedar-policy` | Keep trait-wrapped and sandboxed. Replace only on falsifiable `P-06` exit triggers via the 5-part gate below. |
| `Custody` | `ring`, `libcrux`, `rustls`, `ed25519-dalek`, `blake3`, `sha2`, `hmac`, `subtle`, `zeroize`, `getrandom` | Enforce pinned offline builds, hybrid combiners (`X25519MLKEM768`, `id-MLDSA65-Ed25519-SHA512`), and dual-oracle fuzz tests. Apply `-fno-lto` and pre-strip `objdump` strictly to excluded `srx-pqc-sys` ([ADR-0010](../adr/0010-pqc.md)). Exit only via ADR, external audit, formal proof, and `Wycheproof`/ACVP vectors. |
| `OsAbi` (permanent) | `libc`, `windows-sys`, `/dev/kvm` | Isolate behind `#![deny(unsafe_code)]` leaf crates with `SAFETY:` checks and `Miri`. Not rewrite targets. |

* **5-part `Engine` swap gate:** (1) Golden corpus tests (byte-for-byte WAL crash replay for `srx-store`; frozen `N-1`/`N-4` frames for `srx-proto`). (2) Schema version increment plus read-only legacy adapter verified by checksum. (3) CI fuzz target and seed corpus under `fuzz/`. (4) `CycloneDX 1.6` component tag in `srx-verify` with owner and CPE/PURL. (5) One-release opt-in rollback flag plus `72`-hour ADR waiver for critical CVE fixes (defer any `transition_rollback` ratchet profile until the first `Engine` swap ADR opens).
* **Existing `Zone 2` dispositions:**
  * *`crates/srx-editor/src/{diff,tokens}.rs` (`rscode`, `Apache-2.0`):* Retain existing `RSCode` Section 4(b)/4(d) headers until replaced by a cold-context rewrite from textbook algorithms and `proptest` oracles. (Solo Room A/B rewrites give procedural hygiene, not legal clean-room immunity.)
  * *`brand/community/*.toml` (`20` `MIT` palettes, incl. `monokai.toml`):* Retain all `20` palettes as Class 3 static data assets under `MIT`. Document them via a `REUSE.toml` header comment.
  * *`prangri/crates/pn-site`:* Replace attributed `Lucide` `ISC` inline SVG paths with `srx-icons` IR exports, then remove `ISC` from `prangri/NOTICE:8` and `prangri/REUSE.toml:23-27`.

### 3. Composite Surface Ratchet Schema (`.srx/ratchet.toml`) and Zero-Dep Parser

Each Vyuha repository stores one `.srx/ratchet.toml` (locked in `.github/CODEOWNERS` and `REQUIRED_LOCKS` in Stage 1).

```toml
schema_version = 1
repo = "sharbh"
aggregation = "dedup_union" # deduplicated package IDs across listed manifests

[manifests]
locked = [
  "Cargo.toml",
  "tools/srx-brand/Cargo.toml",
  "tools/srx-docgen/Cargo.toml",
  "tools/srx-dossier/Cargo.toml",
  "tools/srx-flow/Cargo.toml",
  "tools/srx-font/Cargo.toml",
  "tools/srx-pitch/Cargo.toml",
  "tools/srx-research/Cargo.toml",
  "tools/srx-site/Cargo.toml",
  "tools/srx-track/Cargo.toml",
  "tools/srx-xtask/Cargo.toml",
  "tools/srx-pqc-sys/Cargo.toml",
  "tools/srx-arcade/Cargo.toml",
  "tools/srx-arcade-sys/Cargo.toml",
  "tools/srx-flagship/Cargo.toml",
  "tools/srx-flagship-sys/Cargo.toml",
  "tools/srx-island/Cargo.toml",
  "tools/srx-island-sys/Cargo.toml",
]
# Lockfile-less excluded manifests omit --locked until lockfiles exist
unlocked = [
  "vendor/gpui_platform_apple/Cargo.toml",
  "vendor/zed-font-kit/Cargo.toml",
  "fuzz/Cargo.toml",
]
# Excluded submodules (shulni, prangri, gateway, hub, mandrh) use their own .srx/ratchet.toml

[static_graph.runtime_default]
transitive_crates = 0          # populated from measured Stage 1 baseline
native_build_crates = 0        # links.is_some() OR kind includes "custom-build"

[static_graph.optional]
transitive_crates = 0
native_build_crates = 0
# Separate feature profiles for srx-ui (K-INV-15: never --all-features)

[dynamic_artifact]
# Enforced in release/nightly CI jobs only, never offline validate
shipped_binary_kib = 0         # srx + srxd + srx-ui release target
cold_compile_secs = 0
srxd_idle_rss_mib = 50         # per P-07 / design/architecture.md

[zone2]
code_paths = [
  "crates/srx-editor/src/diff.rs",
  "crates/srx-editor/src/tokens.rs",
  "vendor/gpui_platform_apple/**",
  "vendor/zed-font-kit/**",
]

[exit_class_overrides]
# Everything not listed defaults to "RoiRewrite"
gpui_platform_apple = "DisposableShim"
zed-font-kit = "DisposableShim"
rusqlite = "Engine"
tokio = "Engine"
wasmtime = "Engine"
tree-sitter = "Engine"
cedar-policy = "Engine"
ring = "Custody"
rustls = "Custody"
ed25519-dalek = "Custody"
blake3 = "Custody"
sha2 = "Custody"
hmac = "Custody"
subtle = "Custody"
zeroize = "Custody"
getrandom = "Custody"
libc = "OsAbi"
windows-sys = "OsAbi"

# Optional sunset_version keyed by ID parsed directly from deny.toml (single source of truth)
[[deny_sunsets]]
id = "RUSTSEC-2026-0620"
sunset_version = "0.2.0"

[[deny_sunsets]]
id = "reqwest"
sunset_version = "0.3.0"

# Temporary additions: crate, exit_class, trait_wrapper ("exempt:utility" allowed),
# adr_path (checked for "**Status:** Accepted"), sunset_version, reason
# [[allow_increases]]
```

Pure-Rust `tools/srx-xtask/src/ratchet.rs` (`#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, zero external crates) implements `cargo xtask ratchet <check|report|diff> [--base <ref>] [--bootstrap] [--as-of YYYY-MM-DD] [--json]`:

* **`check`:** Validates `.srx/ratchet.toml`, runs `cargo metadata --format-version 1 --offline` (adding `--locked` for `manifests.locked`, omitting for `manifests.unlocked`, using explicit `--filter-platform` triples across Linux/macOS/Windows) via `crate::package::run_cmd_bounded` (`16 MiB` stdout cap, `120 s` timeout), reads files via `crate::dispatch::read_regular_utf8_capped`, and compares SemVer via `crate::release::parse_semver`. Computes deduplicated union across manifests, separates `runtime_default` from `optional` using `resolve.nodes` `dep_kinds` (`dev` ignored), and checks `native_build_crates` (`links.is_some()` or target `kind` contains `"custom-build"`).
* **`report`:** Prints human table or `--json` summary (`{repo, profile, transitive_crates, native_build_crates, zone2_count, expired_sunsets}`).
* **`diff`:** Compares `HEAD` against `--base <ref>` (defaults to `origin/main` in `check`, skipped in offline `validate::run` when no remote ref exists unless `--base` is passed). Accepts `--bootstrap` strictly on the initial PR creating `.srx/ratchet.toml`.
* **Anti-misattribution rule:** Switch `REUSE.toml` `crates/**` from `precedence = "override"` to `precedence = "closest"` (or non-overlapping globs) so deleting a `Zone 2` entry leaves the file unlicensed and fails `reuse lint` natively. In `ratchet.rs`, deleting any entry from `[zone2].code_paths` compared to `git show <base-ref>:.srx/ratchet.toml` requires an accepted ADR reference (`**Status:** Accepted`) and runs a diff-scoped attribution check on removed paths only.
* **Canonical containment and `deny.toml` parity:** Assert `allow-git = []` in `deny.toml`. Resolve every dependency `path` canonically across `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[workspace.dependencies]`, `[patch.*]`, and `[target.'cfg(...)'.dependencies]` and reject only paths that escape `repo_root` or cross a submodule boundary. Keep `deny.toml` valid `cargo-deny` v0.18+ syntax (no custom keys). Read `[advisories].ignore` and `[bans].deny` `wrappers` directly from `deny.toml`; match optional `sunset_version` rows in `[[deny_sunsets]]`. Check `VERSION >= sunset_version` deterministically in `validate`. Run date-based `review_after` reminders strictly on scheduled CI (`org-parity-audit.yml`) or PRs passing `--as-of YYYY-MM-DD`.
* **Auto-pass rule:** Allow a swap without an ADR when `transitive_crates` and `native_build_crates` stay at or below the base-ref ceiling and zero new `zone2.code_paths` enter, even if direct dependency count rises.

### 4. Four-Repo Enforcement and Phased Rollout

* **Centralized CI execution (`Tantrh/.github`):** `reusable-provenance.yml` checks out `Tantrh/sharbh` at a pinned 40-character SHA and runs `cargo run --offline --manifest-path <sharbh>/tools/srx-xtask/Cargo.toml -- ratchet check --base <pr_base_sha>` against the target repository (`fetch-depth: 0` or fetched base SHA).
* **Stage `0a` (repo-local hygiene, decoupled per repo):** `sharbh/deny.toml` `mn-*` bans, plain-ASCII `authors`, `REUSE.toml` Class 3 comment for the `20` `MIT` palettes, `principles/cleanroom.md` count/path fixes, `adr/README.md` header fix (`vendor/PROVENANCE.yaml:27` already documents `dirs`/`option-ext`), `shulni` first-party `sn-site` module (`M-03`), `prangri` `authors` + `rust_2018_idioms = "deny"` + `pn-site` `Lucide` SVG replacement, and `mandrh` hygiene.
* **Stage `0b` (`mandrh` migration — Complete on `origin/main`):** `.gitmodules` HTTPS URL (`https://github.com/Tantrh/mandrh.git`), root `Cargo.toml` `exclude` (`25` entries total), `tools/srx-xtask/src/validate.rs`, and `tools/srx-docgen/src/check.rs` `SKIP_DIRS` already landed. Defer `check_vyuha_nx_parity` until `mandrh/crates/mn-site/assets/nx.css` matches `tools/srx-site`.
* **Stage `0c` (blocking `cargo-deny` matrix):** Flip `run_cargo_deny` in `.github/workflows/ci.yml:922-925` with pinned SHA bump, split `track-b-sn` license check out of job-level `continue-on-error: true` (`ci.yml:541`) into a standalone blocking job, initialize submodules or run per-repo checks for standalone `*-site` workspaces, preserve `srx-ui` `gpui-native`/`gpui-headless` `K-INV-15` split (`ci.yml:471-485`), and keep `bolero-kani` excluded.
* **Stage 1 (`P-01` amendment + blocking ratchet):** Ratify `adr/NNNN-rewrite.md` (`ADR-0052+`, recording `ADR-0019` `5 -> 6` submodule update and human cold review per [GOVERNANCE.md](../GOVERNANCE.md)), land `.srx/ratchet.toml` + `ratchet.rs` + `REQUIRED_LOCKS` (updating the `CODEOWNERS` fixture in `tools/srx-xtask/src/validate.rs`) + `REUSE.toml` `precedence = "closest"` + `.srx/ste-glossary.toml` + `principles/cleanroom.md` + `DEFERRED.md` (only if unimplemented normative items exist), and flip `reusable-provenance.yml` ratchet checks blocking.

---

## Alternatives Considered

### Axis 1: Enforcement Scope (No Ratchet vs. Hard `std`-Only vs. Split Static/Dynamic Ratchet)
* **Pros of alternatives:** Zero ratchet avoids CI parsing; a hard `v0.1.0` `std`-only gate removes all third-party crates before GA; excluding `Mandrh` avoids cross-repo coordination.
* **Cons of alternatives:** No ratchet leaves linked crates unbounded; a `v0.1.0` `std`-only rewrite delays GA by years; excluding `Mandrh` splits Vyuha policy.
* **Technical decision:** Enforce the split `static_graph` + `dynamic_artifact` Composite Surface Ratchet across all four Vyuha repositories, keeping `v0.1.0` unblocked.

### Axis 2: Ratchet Metric (Direct Crate Count vs. Composite Surface)
* **Pros of direct count:** Trivial `Cargo.toml` scan.
* **Cons of direct count:** Bypassed by umbrella crates (such as `image` enabling `15` features) and ignores transitive `unsafe`, C build scripts, and excluded/`*-site` manifests.
* **Technical decision:** Measure deduplicated transitive crates and native-build crates across every manifest, with release-job dynamic budgets.

### Axis 3: High-Risk Primitives (`Custody`/`OsAbi` vs. Un-Gated Rewrites vs. `Bucket D` Only)
* **Pros of alternatives:** Uniform sunsets simplify policy labels; internal-only tests avoid external audit costs.
* **Cons of alternatives:** Formal proofs and internal tests do not prove constant-time execution or prevent LLVM optimizer elision; Rust cannot replace `libc`/`windows-sys` without `unsafe`; `ADR-0010` requires external audits.
* **Technical decision:** Protect audited crypto/TLS under `ExitClass::Custody` (ADR + external audit + formal proof + `Wycheproof`/ACVP) and OS ABIs under permanent `ExitClass::OsAbi`.

### Axis 4: Existing `Zone 2` Code and `P-12` Boundary (Pre-`v0.1.0` Purge vs. `DisposableShim`)
* **Pros of purge:** Drops `REUSE.toml` non-`Apache-2.0` count before GA.
* **Cons of purge:** Violates `P-12`, breaks `vendor/gpui_platform_apple/src/text_system.rs:25-33` (`font-kit`), risks re-pulling `MPL-2.0` `dwrote`/`option-ext`, and wastes effort on `20` non-executable Class 3 hex palettes.
* **Technical decision:** Freeze `vendor/gpui_platform_apple` and `vendor/zed-font-kit` under `ExitClass::DisposableShim`, keep `20` palettes in Class 3, and retain `rscode` attribution until cold-context textbook-spec replacement.

### Axis 5: Parser and Config Architecture (`ratchet.toml` vs. YAML / `tools/srx-ratchet` / `cargo-deny` JSON)
* **Pros of alternatives:** YAML matches `AGENTS.md` doc preference; `tools/srx-ratchet` uses `serde`/`toml`; `cargo-deny` JSON avoids custom graph parsing.
* **Cons of alternatives:** YAML requires an extra custom parser alongside TOML (`Cargo.toml`, `deny.toml`, `REUSE.toml`); a new crate adds third-party deps to the ratchet tool and an 18th excluded `tools/srx-*` crate; `cargo-deny` JSON couples local offline checks to an external CLI schema.
* **Technical decision:** Use `.srx/ratchet.toml` (one minimal zero-dependency TOML reader in `tools/srx-xtask`) plus minimal `cargo metadata` JSON parsing via shared `srx-xtask` library helpers.

---

## Risks and Limits

Full licensing, custody, and commercial risk models live in [design/sovereignty.md](./sovereignty.md) and [design/business.md](./business.md). Key risks specific to this amendment:

| Risk or Limit | Impact | Mitigation |
| :--- | :--- | :--- |
| Custom zero-dep TOML/JSON parser bugs | False pass or false fail in CI | Strict subset rules (fail closed on duplicate/unknown keys, max depth, UTF-8), negative test suite, and `--offline` determinism. |
| Solo Room A/B rewrite exposure | Not legal clean-room immunity | Retain Section 4(b)/4(d) attribution until cold-context textbook-spec plus `proptest` rewrite; disclose limit honestly. |
| Unfunded external audit for `ExitClass::Custody` | Crypto crates stay in `Custody` indefinitely | Expected trade-off; keep `ADR-0010` offline pins, hybrid combiners, and dual-oracle fuzzing active. |
| Static graph misses dynamic size/RSS creep | PR passes `validate` but bloats binaries | Dedicated release/nightly CI jobs enforce `[dynamic_artifact]` ceilings. |
| `72`-hour CVE waiver abused at `VERSION 0.0.1` | Temporary waivers linger | Require dated `expiry` in CI audit reports (`org-parity-audit.yml`) and explicit ADR link. |
| Cross-repo drift between `Sharbh` and sibling repos | Inconsistent ratchet checks | Run one SHA-pinned `reusable-provenance.yml` workflow across all four Vyuha repositories. |

---

## Non-Functional Requirements

* **Security and Privacy:** Store zero keys, tokens, or personal employer domains in `.srx/ratchet.toml` or `ratchet.rs`. Fail closed on duplicate keys, unknown keys, symlinked manifests, `repo_root` path escapes, or missing `base-ref` (except explicit `--bootstrap`).
* **Performance and Latency:** Target local offline `cargo xtask ratchet check` under `2 s` on cached metadata (measure at Stage 1 baseline; enforce `16 MiB` stdout cap and `120 s` timeout per manifest via `crate::package::run_cmd_bounded`). Execute zero network fetches (`--offline`).
* **Rollout and Rollback:** Complete Stage `0a` and `0c` (Stage `0b` is already complete on `origin/main`) before Stage 1. Keep `continue-on-error: true` strictly on `track-b-sn` compile/test parity per [ADR-0009](../adr/0009-shulini.md), never on license or ratchet checks. Retain outgoing `ExitClass::Engine` crates behind an opt-in rollback flag for `1` minor release.

---

## Research Evidence Base

| Reference | Relation | Grounding in This Design |
| :--- | :--- | :--- |
| [`10.1145/361598.361623`](https://doi.org/10.1145/361598.361623) | `adopt` | Parnas information hiding backs trait-wrapped `Foundation` boundaries so upstream swaps stay local. |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | High upkeep cost of custom UI toolkits justifies freezing `vendor/gpui_platform_apple` and `vendor/zed-font-kit` under `P-12`. |
| [`2612.15912v1`](https://arxiv.org/abs/2612.15912v1) | `counterpoint` | Soundness gaps in `unsafe` Rust justify `ExitClass::OsAbi` confinement with `Miri` instead of raw syscall rewrites. |

---

## Additional Resources

* [principles/cleanroom.md](../principles/cleanroom.md) (`P-01`), [principles/confinement.md](../principles/confinement.md) (`P-02`), [principles/empiricism.md](../principles/empiricism.md) (`P-06`), [principles/toolkit.md](../principles/toolkit.md) (`P-12`).
* [design/sovereignty.md](./sovereignty.md), [design/business.md](./business.md), [design/labs.md](./labs.md), [design/canvas.md](./canvas.md).
* [adr/0009-shulini.md](../adr/0009-shulini.md), [adr/0010-pqc.md](../adr/0010-pqc.md), [adr/0019-licensing.md](../adr/0019-licensing.md).

---

## Future Improvements

* **Optional `Tantrh/catalog` palette split:** Move the `20` Class 3 third-party `MIT` palettes to hash-pinned downloads in `Tantrh/catalog` if core repositories must hold zero third-party data.
* **Upstream `cbindgen` removal monitor:** Monitor upstream `zed-industries/gpui` PRs that remove `MPL-2.0` `cbindgen` so `vendor/gpui_platform_apple` can shrink or retire before `P-12` Step 4.
* **Native `Substrate-K` (`MN-3`) transition gate:** Define hardware fuzz tests, IOMMU/VFIO threat models, and ADR criteria in [Mandrh](https://github.com/Tantrh/mandrh) before retiring `Firecracker` or `Cloud Hypervisor` `Interop`.
* **`transition_rollback` profile:** Add a dedicated temporary rollback feature profile in `.srx/ratchet.toml` when the first `ExitClass::Engine` swap ADR opens.

---

## Detailed Implementation Plan

Make all edits in dedicated worktrees under `~/Knowledge/worktrees/`. Merge Stage `0a` and `0c` independently before Stage 1.

### Target Files to Create, Modify, or Delete

#### Stage `0a` — Repo-Local Hygiene

1. **`deny.toml` (Modify)**
   * Add `[bans]` entries that block `mn-vmm`, `mn-init`, `mn-sim`, `mn-attest`, and `mn-cli`. Keep valid `cargo-deny` v0.18+ syntax (zero custom keys).

2. **`REUSE.toml` (Modify)**
   * Add `#` comment directly above `brand/community/ayu.toml` marking all `20` `MIT` palettes (including `monokai.toml`) as Artifact Class 3 static data assets exempt from the `Zone 2` executable code ban.

3. **`principles/cleanroom.md` and `adr/README.md` (Modify)**
   * In `principles/cleanroom.md`: update `30` to `44` runtime workspace crates, `6`-crate to `9`-crate `UNSAFE_DENY_ALLOWLIST` (`srx-proto-sys`, `srx-pty-sys`, `srx-sandbox-sys`, `srx-pqc-sys`, `srx-arcade-sys`, `srx-flagship-sys`, `srx-island-sys`, `srx-mobile`, `srx-web`), and `crates/srx-font/` to `tools/srx-font/`. Keep the file at `80` lines or fewer.
   * In `adr/README.md`: replace stale hardcoded header line `6` (`39 Accepted, 4 Proposed`) with `Active Index (counts auto-synced below)` so header status never drifts from the synced `adr_index_summary` table.
   * Leave frozen `vendor/zed-font-kit/Cargo.toml` untouched to preserve `vendor/PROVENANCE.yaml` `local_tree_sha256` (`vendor/PROVENANCE.yaml:27` already documents `dirs`/`option-ext`).

4. **`tools/srx-flagship/Cargo.toml` and `tools/srx-island/Cargo.toml` (Modify)**
   * Set plain-ASCII `authors = ["Sarvex Jatasra <sarvex.jatasra@gmail.com>"]` and set `rust_2018_idioms = "deny"` in `tools/srx-island/Cargo.toml`.

5. **External [Shulni](https://github.com/Tantrh/shulni) (`shulni/Cargo.toml`, `shulni/deny.toml`, `shulni/crates/sn-site/Cargo.toml`, `shulni/crates/sn-site/src/`) (Modify)**
   * Set plain-ASCII `authors`. Set `allow-git = []` in `shulni/deny.toml`. Replace the `pn-web` git dependency (`sn-site/Cargo.toml:20`) with a small first-party `sn-site` module (`M-03`).

6. **External [Prangri](https://github.com/Tantrh/prangri) (`prangri/Cargo.toml`, `prangri/crates/pn-xtask/Cargo.toml`, `prangri/crates/pn-site/Cargo.toml`, `prangri/deny.toml`, `prangri/NOTICE`, `prangri/REUSE.toml`, and `prangri/crates/pn-site/src/*.rs`) (Modify)**
   * Set `authors = ["Sarvex Jatasra <sarvex.jatasra@gmail.com>"]` across all three manifests and set `rust_2018_idioms = "deny"` in `prangri/Cargo.toml`. Add `allow-git = []` in `prangri/deny.toml` (keep minimal wall without unused `ring`/`Unicode-3.0`/`CDLA-Permissive-2.0`). Replace `Lucide` `ISC` inline SVG icon paths in exact `pn-site/src/` icon files with `srx-icons` IR exports, then remove `ISC` notices from `prangri/NOTICE:8` and `prangri/REUSE.toml:23-27`.

7. **External [Mandrh](https://github.com/Tantrh/mandrh) (`mandrh/Cargo.toml`, `mandrh/crates/mn-xtask/Cargo.toml`, `mandrh/deny.toml`, `mandrh/NOTICE`, `mandrh/README.md`) (Modify)**
   * Set plain-ASCII `authors`. Add `allow-git = []` if absent in `mandrh/deny.toml`. Note standalone `mn-site` external dependencies (`flate2`, `rustls`, `rustls-native-certs`) in `mandrh/NOTICE`. Align `mandrh/README.md:66` with accepted `ADR-0033`.

#### Stage `0b` — `mandrh` Submodule Migration (Complete on `origin/main`)

* `.gitmodules` already mounts `mandrh` at `https://github.com/Tantrh/mandrh.git`.
* Root `Cargo.toml` already includes `"mandrh"` in `[workspace].exclude` (`25` entries total).
* `tools/srx-xtask/src/validate.rs` (`ALLOWED_SUBMODULES`, `ZERO_ENTITLEMENT_SUBMODULES`, `SELF_VALIDATOR_RELPATHS`) and `tools/srx-docgen/src/check.rs` (`SKIP_DIRS`) already include `"mandrh"`.
* Defer `check_vyuha_nx_parity` until `mandrh/crates/mn-site/assets/nx.css` matches `tools/srx-site`.

#### Stage `0c` — Blocking `cargo-deny` Matrix

8. **`.github/workflows/ci.yml` and `Tantrh/.github` `reusable-provenance.yml` (Modify)**
   * Bump pinned 40-char SHA for `reusable-provenance.yml` and remove `run_cargo_deny: false` (`ci.yml:922-925`). Split the `track-b-sn` `cargo-deny` step out of job-level `continue-on-error: true` (`ci.yml:541`) into a standalone blocking job (keep compile/test parity advisory per [ADR-0009](../adr/0009-shulini.md)). Loop `cargo deny --config deny.toml --manifest-path <path> --all-features check` across locked manifests (skipping `srx-ui` `--all-features` to keep `gpui-native`/`gpui-headless` `K-INV-15` split at `ci.yml:471-485`, and excluding `bolero-kani`). Run `*-site` checks inside each repository's own CI.

#### Stage 1 — `P-01` Amendment, Composite Surface Ratchet, and `image` Trim

9. **`adr/NNNN-rewrite.md` (Create, next sequential slot `ADR-0052+`) and `adr/README.md` (Modify)**
   * Ratify the `P-01` amendment, `ExitClass` taxonomy, `.srx/ratchet.toml` exception, `ADR-0019` `5 -> 6` submodule update, Open Protocol Standards split, and human cold-review sign-off per [GOVERNANCE.md](../GOVERNANCE.md). Register `ADR-NNNN` (next sequential slot, `ADR-0052+`) in `adr/README.md` (and update `ADR-0019` rows to `6-repo`).

10. **`principles/cleanroom.md`, `principles/README.md`, `.srx/ste-glossary.toml`, `.agents/rules/sharbh.md`, and `DEFERRED.md` (Modify)**
    * Keep `principles/cleanroom.md` at `80` lines or fewer: add 2–3 lines for the net-new `Zone 2` code ban and narrow non-veto carve-out (SPDX/license/`unsafe` still veto; only rewrite timing defers to `P-06`/`P-12`). In `principles/README.md`, add `P-01 vs. P-06` and `P-01 vs. P-07` rows, update `P-01 vs. P-12`, and add `Vyuha`, `ExitClass`, `Wycheproof`, and `Substrate-K` glossary entries. Declare new Technical Names in `.srx/ste-glossary.toml`. Run `cargo xtask flow agents render` (do not edit generated rule files by hand). Add `DEFERRED.md` rows only for genuinely unimplemented normative requirements.

11. **`REUSE.toml` and `.github/CODEOWNERS` (Modify)**
    * Change `crates/**` in `REUSE.toml` from `precedence = "override"` to `precedence = "closest"` (or non-overlapping globs) so deleted `Zone 2` entries fail `reuse lint` natively. Add `/.srx/ratchet.toml` and `/Cargo.lock` to `.github/CODEOWNERS` (`/Cargo.toml` and `/deny.toml` are already locked).

12. **`.srx/ratchet.toml` (Create in `sharbh`, `shulni`, `prangri`, `mandrh`)**
    * Populate measured Stage 1 baseline values using the exact schema in Technical Plan Section 3 (excluding `mandrh` from `sharbh` manifest list because `mandrh` owns its own `.srx/ratchet.toml`).

13. **`tools/srx-xtask/src/ratchet.rs` (Create), `tools/srx-xtask/src/lib.rs` (Modify), `tools/srx-xtask/src/main.rs` (Modify), `tools/srx-xtask/src/validate.rs` (Modify), and `tools/srx-xtask/tests/ratchet.rs` (Create)**
    * Export `pub mod ratchet;` in `lib.rs`. Import `ratchet` in `main.rs`, add CLI usage text, and add `"ratchet" => ratchet::run(&repo_root, rest)` in `match cmd`.
    * In `ratchet.rs` (`#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`), reuse `crate::package::run_cmd_bounded` (`16 MiB` cap), `crate::dispatch::read_regular_utf8_capped`, and `crate::release::parse_semver`. Implement minimal TOML reader, minimal JSON reader for `cargo metadata --format-version 1 --offline`, `resolve.nodes` edge separation, canonical `repo_root` containment check across all Cargo dependency tables, `allow-git = []` check, base-ref `zone2.code_paths` removal ADR check, `VERSION >= sunset_version` gate, `--bootstrap`, `--as-of YYYY-MM-DD`, and `report`/`diff`/`--json` outputs.
    * In `validate.rs`, add only a single `crate::ratchet::check` call, add `"/.srx/ratchet.toml"` and `"/Cargo.lock"` to `REQUIRED_LOCKS`, and update the hardcoded fixture in `sovereignty_guards_enforce_apache2_retired_key_and_codeowners`. Add unit and negative tests in `tests/ratchet.rs`.

14. **`vendor/gpui_platform_apple/Cargo.toml` (Modify — conditional on caller check, post-Phase A of `design/canvas.md`)**
    * Verify zero callers of the `12` non-core `image` features (`bmp`, `dds`, `exr`, `ff`, `gif`, `hdr`, `ico`, `pnm`, `qoi`, `rayon`, `tga`, `tiff`) in `vendor/gpui_platform_apple/src/` and `srx-ui`. Reduce `image` features from `15` (`14` codecs plus `rayon`) to `["jpeg", "png", "webp"]`. Keep `vendor/gpui_platform_apple` and `vendor/zed-font-kit` frozen under `ExitClass::DisposableShim`.

### Verification Plan

* **Stage 0 checkpoint:** Run `cargo xtask validate` and `cargo deny --config deny.toml --all-features check` across locked manifests before starting Stage 1.
* **Unit and integration tests:** Run `cargo test --manifest-path tools/srx-xtask/Cargo.toml`. In `tools/srx-xtask/tests/ratchet.rs`, verify:
  * Rejects duplicate keys and unknown keys in `.srx/ratchet.toml`.
  * Rejects deleting a `zone2.code_paths` entry without an accepted ADR path.
  * Rejects transitive growth in umbrella crates.
  * Auto-passes swaps that do not raise `transitive_crates` or `native_build_crates`.
  * Rejects expired `[[deny_sunsets]]` rows (`VERSION >= sunset_version`).
  * Rejects Cargo `path` entries escaping `repo_root` across all dependency tables (while permitting intra-repo `../` paths in `fuzz/` and `*-site/`).
  * Fails closed on missing `--base <ref>` unless `--bootstrap` is passed.
  * Verifies `report`, `diff`, and `--json` outputs.
* **Lint check:** Run `cargo clippy --manifest-path tools/srx-xtask/Cargo.toml --all-targets -- -D warnings`.
* **Supply-chain and license checks:** Run `cargo xtask validate`, `cargo xtask ratchet check --base origin/main`, `cargo deny --config deny.toml --manifest-path <path> --all-features check` across `.srx/ratchet.toml` locked manifests (preserving `srx-ui` `K-INV-15` split), and `reuse lint`.
* **Docs, STE-100, and agent rules:** Run `cargo xtask docs sync && cargo xtask docs check`, `cargo run -p srx-lint -- --errors-only --glossary .srx/ste-glossary.toml principles/*.md`, `cargo xtask research audit-citations`, and `cargo xtask flow agents render && cargo xtask flow agents check`.
* **Conditional macOS check (Item 14):** Run `cargo test --manifest-path vendor/gpui_platform_apple/Cargo.toml --features runtime_shaders,test-support` and `cargo test -p srx-ui --features gpui-native`.

--------------------------------------------------------------------------------

*Drafted with EGM*
