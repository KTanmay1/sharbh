# ADR-0054: First-Party Clean-Room Rewrite Boundary and Composite Surface Ratchet

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** `2027-01-01`
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Amends:** [ADR-0019](./0019-licensing.md) and [P-01](../principles/cleanroom.md)
* **References:** [ADR Index](./README.md) | [Rewrite Design](../design/rewrite.md) | [Review Report](../design/audit.md) | [P-01 Clean-Room](../principles/cleanroom.md) | [P-06 Empiricism](../principles/empiricism.md) | [P-12 Toolkit](../principles/toolkit.md) | [Sovereignty Defense](../design/sovereignty.md) | [Shulni](https://github.com/Tantrh/shulni) | [Prangri](https://github.com/Tantrh/prangri) | [Mandrh](https://github.com/Tantrh/mandrh)

---

## Context

Sharbh mandates clean-room pure-Rust rewrites for differentiating subsystems. Before this decision, no automated gate blocked net-new copied or vendored third-party executable code (`Zone 2`), capped transitive crate growth, or separated permanent Open Protocol Standards from replaceable crates.

Under `M-01` Two-Phase Precedence, `Rank 1` (`P-01`) overrides `Rank 2` (`P-06`) and `Rank 3` (`P-12`). Unscoped rewrite mandates collide with `P-12` (freezing `vendor/gpui_platform_apple` and `vendor/zed-font-kit`) and `ADR-0010` (audited PQC kernels). Because `ADR-0001` through `ADR-0053` exist on `origin/main`, this record claims `ADR-0054`.

## Decision

1. **Ban net-new `Zone 2` executable code:** Block all net-new copied, vendored, or source-adapted third-party executable code across `Sharbh`, `Shulni`, `Prangri`, and `Mandrh`. Existing files keep `Apache-2.0` Section 4(b)/4(d) attribution until replaced.
2. **Adopt five `ExitClass` lanes and narrow the `P-01` carve-out:** Classify external dependencies as `RoiRewrite` (default), `DisposableShim`, `Engine`, `Custody`, or `OsAbi`. Split permanent Open Protocol Standards (`MCP`, `ACP`, `LSP`, `DAP`, `SCIP`, `OTLP`, `SARIF`, `WASI`, `Git`, `OCI`) from third-party crates. SPDX, license, and `unsafe` breaches still veto unconditionally under `P-01`; only rewrite timing defers to `P-06` and `P-12`.
3. **Adopt `.srx/ratchet.toml` (TOML exception):** Store Composite Surface Ratchet ceilings in `.srx/ratchet.toml` (matching `Cargo.toml`, `deny.toml`, `REUSE.toml`, `about.toml`, and `.srx/ste-glossary.toml`). Implement the zero-dependency checker in `tools/srx-xtask/src/surface.rs` behind `cargo xtask ratchet` so `tools/srx-xtask/src/ratchet.rs` stays dedicated to `cargo xtask tdd clippy-ratchet`.
4. **Separate `manifests.locked` and `manifests.unlocked`:** List root `Cargo.toml` and all `17` `tools/srx-*/Cargo.toml` crates under `manifests.locked` (`--offline --locked`). List `fuzz/Cargo.toml` under `manifests.unlocked` (`--offline`, auto-cleaning temporary `Cargo.lock`). Keep `vendor/gpui_platform_apple` and `vendor/zed-font-kit` frozen under `ExitClass::DisposableShim`; resolve their graphs offline through root `Cargo.toml` `[patch.crates-io]` and `crates/srx-ui/Cargo.toml` (`gpui-native`, `gpui-headless`).
5. **Switch `REUSE.toml` `crates/**` to `precedence = "closest"` and lock `.srx/ratchet.toml`:** Remove `precedence = "override"` from `["crates/**", "tools/**", "benches/**"]` so deleted `Zone 2` annotations fail `reuse lint` natively. Lock `/.srx/ratchet.toml` and `/Cargo.lock` in `.github/CODEOWNERS` and `REQUIRED_LOCKS`.
6. **Update `ADR-0019` submodule topology (`5 -> 6`):** Record `mandrh` (`https://github.com/Tantrh/mandrh.git`) inside the `6`-submodule allowlist (`shulni`, `prangri`, `mandrh`, `gateway`, `hub`, `catalog`).

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Decision |
| :--- | :--- | :--- | :--- |
| [`10.1145/361598.361623`](https://doi.org/10.1145/361598.361623) | `adopt` | [orchestration](../research/orchestration.md) | Parnas information hiding backs trait-wrapped `Foundation` boundaries so upstream swaps stay local. |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | High toolkit upkeep cost justifies freezing `vendor/gpui_platform_apple` and `vendor/zed-font-kit` under `ExitClass::DisposableShim`. |
| [`2612.15912v1`](https://arxiv.org/abs/2612.15912v1) | `counterpoint` | [verification](../research/verification.md) | Unsafe Rust soundness gaps justify isolating `libc`, `windows-sys`, and `/dev/kvm` under permanent `ExitClass::OsAbi`. |

## Consequences

* **Positive:** Bounds transitive and native-build dependency growth at measured baseline (`615/101` `runtime_default`, `1156/182` `optional`, `4` `Zone 2` paths) with zero external crates in `srx-xtask`. Blocks net-new `Zone 2` code and unapproved removals. Auto-passes neutral dependency swaps.
* **Trade-off:** Adds one minimal TOML and JSON subset parser in `tools/srx-xtask/src/surface.rs` and requires accepted ADRs for ceiling increases or `Zone 2` removals.
* **Deferred:** Sibling-repo Stage `0a` (`shulni`, `prangri`, `mandrh`), centralized `Tantrh/.github` `reusable-provenance.yml` ratchet invocation, and conditional `vendor/gpui_platform_apple` `image` feature trimming stay tracked in [design/rewrite.md](../design/rewrite.md).

## Alternatives Considered

* **Direct crate-count ratchet only:** Rejected; umbrella crates (`image` with `15` features) bypass direct counts and hide native build scripts.
* **Hard `std`-only rewrite before `v0.1.0`:** Rejected; blocks GA release and discards audited `Custody` crypto and `OsAbi` boundaries.
* **Delete `vendor/zed-font-kit` immediately:** Rejected; breaks `gpui_platform_apple/src/text_system.rs` and risks pulling banned `MPL-2.0` `dwrote` and `option-ext`.
* **YAML ratchet config or new `tools/srx-ratchet` crate:** Rejected; YAML adds a second custom format beside `Cargo.toml`/`deny.toml`/`REUSE.toml`, and a new crate adds an 18th excluded tool manifest.
