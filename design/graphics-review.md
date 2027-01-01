# Sharbh Graphics Policy — Consolidated 5-Stage Review Report

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Resolved
* **Standard:** ASD-STE100 Issue 9
* **References:** [Graphics Policy Design](./graphics.md) | [Design Index](./README.md) | [Canvas Design](./canvas.md) | [Morph Design](./morph.md) | [Prangri Graphics Review](https://github.com/Tantrh/prangri/blob/main/design/graphics-review.md) | [Shulni Shaders Review](https://github.com/Tantrh/shulni/blob/main/design/rfc-shaders-review.md)

## Executive Verdict

**GO — All Findings Resolved in Place:** `8` Blockers, `6` Majors, `4` Nits resolved in [Graphics Policy Design](./graphics.md).

This report consolidates all findings from Stages 5 (Initial Zoom Out and Inventive Catalyst), 6 (Comprehension), 7 (Design Critique, Structural, and Style), 8 (Intermediate Zoom Out), and 9 (Implementation Readiness and Codebase Details) across [Graphics Policy Design](./graphics.md) (`FeatureRange: 1..175`, `DetailedRange: 176..228`).

## Blockers

### `SRX-B1` — Track A Zero-Fork Stock GPUI Contradicts Shader, HDR, Fence-Drain, and Sentinel Scope
* **Stages:** 5, 6, 7, 8
* **Lines:** `L11`, `L26`, `L40–59`, `L80–93`, `L110–151`, `L196–214`
* **Defect:** Stock `gpui = "=0.3.0"` hardcodes `BGRA8Unorm` SDR, exposes no post-process shader hook, and allocates `0 B` of offscreen targets (`design/canvas.md:178`). Yet CUJs 2–3 and Items 1/3/4/5/6 specify Track A `srx-ui` executing Layer 0 `SrxShaderPack` shaders, HDR, `UserShaderConfig`, out-of-process `sn-shader` reload, `SRX_DISABLE_SHADERS`, `SRX_DISABLE_HDR`, `Vault 0` shader stripping, real GPU fence drain (`<= 250 ms`), and `graphics-boot-sentinel.v1` (`3`-frame disarm vs `Dormant0Hz`).
* **Fix:** Strip all unexecutable shader, HDR, `UserShaderConfig`, Vault 0 stripping, GPU fence-drain, and boot-sentinel plumbing out of Track A `v0.1.0`/`v0.2.0` (deferring them to Track B Prangri `Gfx-M2`/`Gfx-M3`). Scope Track A `design/graphics.md` strictly to flat `[surface]` opacity, `OrgMdm` opacity floor, defensive `INV-SURF-02` repo rejection (`[surface]`/`[graphics]`/`[shader]`), `K-INV-15` `gui.rs` wall checks, and HTTPS Active Pointers.

### `SRX-B2` — `cargo xtask track check` Does Not Enforce `K-INV-15` or Crate Count
* **Stages:** 8, 9
* **Lines:** `L224`
* **Defect:** `cargo xtask track check` runs `srx-track check` (validates `features/ledger.yaml`). It never inspects the `44` workspace crates, Track B Cargo edges, or `wgpu`/`naga`. Meanwhile `cargo xtask gui wall` (`crates/srx-xtask/src/gui.rs:251-322,352`) omits `"naga"` from `FORBIDDEN_SURFACE_CRATES`, omits both `"wgpu"` and `"naga"` from `FORBIDDEN_SRXD_CRATES`, and omits `srx-kernel`, `srx-store`, and `srx-sys`.
* **Fix:** Add `crates/srx-xtask/src/gui.rs (Modify)` to Target Files to extend `run_wall()` across `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, and `srx-web` (zero `wgpu`/`naga`/Track B). Replace `track check` in Verification Plan with `cargo xtask gui wall`, `cargo xtask validate`, `cargo deny check`, and `cargo tree`.

### `SRX-B3` — Non-Existent Opcode `CMD_UI_EFFECTS_YIELD_ACK` and `UiEffectsYieldAck` Mismatch
* **Stages:** 7, 9
* **Lines:** `L47`, `L54`, `L85`, `L99`, `L143`, `L168`, `L191`
* **Defect:** `crates/srx-proto/src/version.rs:318-323` defines `0x0329`–`0x032B` only (`0x032C` is `CMD_QUOTA_SUMMARY`); `CMD_UI_EFFECTS_YIELD_ACK` does not exist. `CMD_UI_EFFECTS_YIELD` (`0x032B`) returns `srx_proto::UiEffectsYieldAck { seq, reclaimed_bytes, active_profile, effects_paused }` (`crates/srx-proto/src/surfaces.rs:1421-1426`), not `reclaimable_offscreen_bytes`. CUJ 3 also conflates advisory `0x032A` (no `ACK`) with `0x032B`.
* **Fix:** Replace `CMD_UI_EFFECTS_YIELD_ACK` with `srx_proto::UiEffectsYieldAck` (reporting `reclaimed_bytes = 0` honestly in Track A `Gfx-M1`), and separate advisory `0x032A` from `0x032B`.

### `SRX-B4` — Wrong `plugin.toml` Crate, Missing `.srx/plugins.toml`, and Incomplete `config.rs` Hooks
* **Stages:** 7, 8, 9
* **Lines:** `L29`, `L43`, `L88`, `L122`, `L184–187`
* **Defect:** `plugin.toml` is parsed by `crates/srx-mcp/src/plugin.rs:42-77` (`PluginManifestToml`), where `#[serde(deny_unknown_fields)]` already rejects unknown top-level `[graphics]`/`[shader]`/`[surface]` tables. `specs/surfaces.md:1001` also covers `.srx/plugins.toml` (plural). In `crates/srx-kernel/src/config.rs`, `toml_to_jcs`, `repo_config_toml_to_jcs`, `apply_layer`, and `parse_surface_config_layers` currently inspect only `"surface"` and `"ui"`—missing `"graphics"` and `"shader"`.
* **Fix:** Keep `PartialConfig` unchanged, update all four functions in `crates/srx-kernel/src/config.rs` to reject `[graphics]` and `[shader]` in repo `.srx/config.toml` and `.srx/plugins.toml`, and add a regression test (no production code edit needed) for `crates/srx-mcp/src/plugin.rs`.

### `SRX-B5` — Unclosed Open Questions (`Q1`–`Q3`), `PartialConfig` Downgrade Trap, and Unit Contradiction
* **Stages:** 6, 7, 8, 9
* **Lines:** `L28–34`, `L38–39`, `L58–68`, `L102–117`, `L153`, `L160`
* **Defect:** `Q1`–`Q3` stay open while text commits to incompatible assumptions: `Q1` leaves Win/Linux `<= F3` open (`L38` locks it); `Q2` leaves float `0.0..=1.0` vs integer `0..=100` open (`L35`/`L115` assume floats, while `UserSurfaceConfig` uses `level_pct: Option<u8>`); `Q3` leaves `ADR-0021` amendment open (banned by `canvas.md:255`). Also, claiming flat `[surface]` keys downgrade safely contradicts stating `PartialConfig` (`#[serde(deny_unknown_fields)]`) parses them.
* **Fix:** Close `Q1` (`<= F3` fail-closed Win/Linux in Track A `Gfx-M1`), close `Q2` (integer `chrome_opacity_pct` `0..=100` matching `level_pct` — zero float parsing), close `Q3` (leave `Proposed` `ADR-0021` untouched; create `adr/NNNN-graphics.md` `>= ADR-0032`), and document the exact `[surface]` scanner boundary outside `PartialConfig`.

### `SRX-B6` — Heavy Duplication with `design/canvas.md` and `crates/srx-kit/src/morph.rs`
* **Stages:** 5, 7, 8
* **Lines:** `L31`, `L38`, `L49–50`, `L145–151`, `L187–194`, `L202`
* **Defect:** Adds parallel `GraphicsFaultRecord` and `VramAccounting` DTOs in `SrxCapRing` (`crates/srx-kit/src/mcp_host.rs`) and `srx-kit/src/morph.rs`, duplicating `canvas.md`'s single pinned `MorphClampDiagnostic` slot and existing `OffscreenTargetBudget`. Also restates `canvas.md` Stage 1 deliverables.
* **Fix:** Reuse `canvas.md`'s single pinned diagnostic slot in `SrxCapRing`, keep `OffscreenTargetBudget` for `Gfx-M2`+, and delegate Stage 1 remediation strictly to `design/canvas.md`.

### `SRX-B7` — Directory-Only Paths, Invalid ADR Filename, `ConfigLayer` Gaps, and MDM Polarity Trap
* **Stages:** 6, 7, 9
* **Lines:** `L30`, `L40`, `L45`, `L104`, `L108`, `L118`, `L184–215`
* **Defect:** Items 5, 6, and 7 list directories (`crates/srx-collab/`, `crates/srx/src/`, `crates/srx-kernel/tests/`) instead of files (`identity.rs`, `main.rs`/`diag.rs`, `kernel.rs`). Item 4 collapses 6 files into one paragraph. Item 8 writes `adr/ADR-NNNN-graphics.md` instead of `adr/NNNN-graphics.md`. `ConfigLayer 0..=4` precedence is undefined (`OrgMdm` must be a monotonic tighten-only clamp, never overriding `Cli` kill-switches), and `org_mdm_disable_user_shaders (default false for custom shaders)` has confusing inverted polarity.
* **Fix:** Name exact files, split Item 4 per-file, rename to `adr/NNNN-graphics.md`, document `ConfigLayer 0..=4` monotonic tighten-only precedence, and use unambiguous `org_mdm_min_opacity_pct` / `org_mdm_disable_low_contrast_opt_in` (deferring shader/HDR MDM keys to `Gfx-M2`).

### `SRX-B8` — Banned Verb `Ensure`, ASD-STE100 Breaches, and Missing Glossary / Active Pointer Boilerplate
* **Stages:** 6, 7
* **Lines:** `L12–20`, `L26–30`, `L34–44`, `L58–59`, `L64–84`, `L92–130`, `L142–163`, `L172–174`, `L188–198`, `L218–224`
* **Defect:** Line 162 uses banned filler verb `Ensure` (`AGENTS.md` §4). Multiple sentences exceed `25`/`20` words (`L29` = 41w, `L30` = 36w, `L80` = 35w, `L193` = 36w, `L198` = 41w) or contain non-TN `-ing` forms. Omits `## Glossary` (unlike `prangri/design/graphics.md` and `design/canvas.md`), `[Cargo.toml](../Cargo.toml)` link, and `git submodule update --init shulni prangri` note.
* **Fix:** Rewrite `L162` and flagged lines per ASD-STE100, add `## Glossary` + Single-Authority Delta table, and add standard Active Pointer boilerplate.

## Majors

* **`SRX-M1` (Stages 5, 7, 9 — `BLAKE3` Unification and Cross-OS Containment for `Gfx-M2`):** Unify `shader_sha256` with `BLAKE3` (`shader_blake3`) across all three repos. For deferred `Gfx-M2` user shader loading, require component-wise `openat(O_NOFOLLOW | O_DIRECTORY)` (or Windows `FILE_FLAG_OPEN_REPARSE_POINT` + owner ACL), reject temp/world-writable `$XDG_CONFIG_HOME`, and pass opened bytes over `stdin` to `sn-shader --stdio`.
* **`SRX-M2` (Stage 8 — `content_opacity` vs. `canvas.md` Opaque `MainStage`):** Reconcile Track A `Zone 1` (`MainStage`) staying opaque (`alpha = 1.0` per `design/canvas.md:177,324`) vs. `content_opacity_pct` / Low-Contrast Opt-In (deferring `content_opacity` to Prangri `Gfx-M1`/`Gfx-M2`, keeping Track A scoped to `chrome_opacity_pct` on Zone 2).
* **`SRX-M3` (Stage 7 — Memory Thresholds and `K-INV-12`/`INV-SURF-25` Scrubbing):** Document the `>= 24 GiB` UMA vibrancy gate (`canvas.md:191`) and `>= 32 GiB` UMA / `>= 6–8 GiB` dGPU HDR gate, and mandate `K-INV-12` scrubbing + `<HOME>` redaction (`INV-SURF-25`) on `SrxCapRing` / `srx doctor --json`.
* **`SRX-M4` (Stage 7 — Session-Preserving Reopen Mechanism):** Specify whether Reopen uses in-process GPUI window replacement or WAL flush + `TransferManifest` / `CMD_ADOPT_HANDOVER` (`0x000C`).
* **`SRX-M5` (Stage 9 — Missing Crate Tests and Concrete Assertions):** Add `-p srx-mcp -p srx` (and `-p srx-collab --features identity-sync` if touched) plus concrete per-file test assertions to Verification Plan.
* **`SRX-M6` (Stage 5 — Dual `[surface]` TOML Parser Risk):** Consolidate native `[surface]` parsing in `srx-kernel` (`toml_edit`), leaving `UserSurfaceConfig` in `srx-kit` as a pure-data DTO populated by the host.

## Nits

* **`SRX-N1` (Stage 7):** Route `FX: Paused · LLM` to `MorphPopover` / out-of-flow `TransientStatusToast` when `StatusBar` is `0 px` in `ThreadFirst` (`canvas.md:142`).
* **`SRX-N2` (Stage 7):** Prefix `UserGlobal` as `ConfigLayer::UserGlobal` for symmetry.
* **`SRX-N3` (Stage 6):** Gloss `0 px shift` (zero layout reflow), `cx.open_window(...)`, `IME`, and `a11y`.
* **`SRX-N4` (Stage 7):** Drop passive `Rejected by author:` prefixes in `## Alternatives Considered`.

## Stage 8 Intermediate Zoom Out Disposition

| Proposed Stage 5–7 Mitigation | Disposition | Rationale |
| :--- | :---: | :--- |
| Strip unexecutable shader/HDR/fence-drain plumbing from Track A | **KEEP** | Matches stock `gpui 0.3.0` (`BGRA8Unorm`, zero shader hook, `reclaimed_bytes == 0`). |
| Reuse `canvas.md`'s single pinned diagnostic slot in `SrxCapRing` | **KEEP** | Avoids parallel `GraphicsFaultRecord`/`VramAccounting` bloat inside `srx-kit`. |
| Extend `crates/srx-xtask/src/gui.rs` `run_wall()` for `K-INV-15` | **KEEP** | Fixes real gap where `track check` ignores Cargo dependency trees. |
| Retain Track A shader/HDR `INV-SURF-02` + `OrgMdm` + sentinel toggles | **CUT/DEFER** | Placebo dead code once shaders/HDR are stripped; `PluginManifestToml` already denies unknown tables. |
| Custom fixed-point decimal string parser for `0.0..=1.0` floats | **CUT** | Use integer `*_pct` (`0..=100`) matching existing `level_pct` in `morph.rs`. |
| Restate `design/canvas.md` Stage 1 deliverables | **CUT** | Keep `design/graphics.md` a lean Track A host-policy delta with links. |

## Traceability Matrix

| Consolidated ID | Source Stage Findings |
| :--- | :--- |
| `SRX-B1` | Stage 5 ZO-1, IC-1; Stage 6 C-1; Stage 7 D-1; Stage 8 KEEP-1, BLK-1 |
| `SRX-B2` | Stage 8 KEEP-3; Stage 9 CD-1 |
| `SRX-B3` | Stage 7 D-7; Stage 9 IR-3, CD-2 |
| `SRX-B4` | Stage 7 D-6; Stage 8 BLK-1; Stage 9 IR-4, CD-3, CD-5 |
| `SRX-B5` | Stage 6 C-2, C-6; Stage 7 D-4, ST-5; Stage 8 MAJ-1; Stage 9 IR-2 |
| `SRX-B6` | Stage 5 ZO-2, ZO-3; Stage 7 ST-3; Stage 8 KEEP-2, NIT-1 |
| `SRX-B7` | Stage 6 C-4, C-5; Stage 7 D-2, ST-2; Stage 9 IR-1, IR-4, CD-4 |
| `SRX-B8` | Stage 6 C-3, C-9; Stage 7 ST-1, ST-6, STY-1..17 |
| `SRX-M1` | Stage 5 IC-3; Stage 7 D-3, ST-4; Stage 9 IR-5 |
| `SRX-M2` | Stage 5 ZO-5; Stage 8 BLK-1 |
| `SRX-M3` | Stage 7 D-6, D-7 |
| `SRX-M4` | Stage 7 D-6 |
| `SRX-M5` | Stage 9 IR-6, CD-6 |
| `SRX-M6` | Stage 5 IC-5; Stage 8 MAJ-1 |
| `SRX-N1`..`SRX-N4` | Stage 6 C-10; Stage 7 D-8, ST-7, STY-18 |

## Resolution Ledger

| ID | Status | Resolution Applied in `graphics.md` |
| :--- | :---: | :--- |
| `SRX-B1` | Resolved | Stripped unexecutable shader, HDR, `UserShaderConfig`, fence-drain, and boot-sentinel plumbing out of Track A `Gfx-M1` into deferred roadmap. |
| `SRX-B2` | Resolved | Added `crates/srx-xtask/src/gui.rs` (`run_wall()`) to Target Files and replaced `track check` with `gui wall`, `validate`, `deny`, and `cargo tree`. |
| `SRX-B3` | Resolved | Removed non-existent `CMD_UI_EFFECTS_YIELD_ACK`; aligned `0x032B` with `srx_proto::UiEffectsYieldAck` (`reclaimed_bytes = 0`) and separated `0x032A`. |
| `SRX-B4` | Resolved | Updated all four `config.rs` functions for `.srx/config.toml` and `.srx/plugins.toml`; added regression test for `crates/srx-mcp/src/plugin.rs`. |
| `SRX-B5` | Resolved | Closed `Q1`–`Q3` (`<= F3` Win/Linux, integer `chrome_opacity_pct`, leave `ADR-0021` untouched) and documented scanner boundary outside `PartialConfig`. |
| `SRX-B6` | Resolved | Reused `canvas.md`'s single pinned slot in `SrxCapRing` and delegated Stage 1 deliverables strictly to `canvas.md`. |
| `SRX-B7` | Resolved | Replaced directory-only paths with exact files, split `srx-ui` per-file, renamed `adr/NNNN-graphics.md`, and clarified tighten-only `ConfigLayer 0..=4`. |
| `SRX-B8` | Resolved | Removed `Ensure`, rewrote flagged lines per ASD-STE100, and added `## Glossary` plus `[Cargo.toml]` and submodule note. |
| `SRX-M1` | Resolved | Unified deferred `Gfx-M2` pinning on `shader_blake3` with component-wise `O_NOFOLLOW` / Windows reparse checks and `--stdio` stdin streaming. |
| `SRX-M2` | Resolved | Kept Track A Zone 1 (`MainStage`) opaque (`alpha = 1.0`); deferred `content_opacity_pct` and Low-Contrast Opt-In to Prangri. |
| `SRX-M3` | Resolved | Documented `>= 24 GiB` UMA vibrancy gate and `>= 32 GiB`/`>= 6–8 GiB` HDR gate plus `K-INV-12`/`INV-SURF-25` redaction. |
| `SRX-M4` | Resolved | Specified in-process GPUI `cx.open_window(...)` replacement carrying live `srxd` session IDs. |
| `SRX-M5` | Resolved | Added `-p srx-mcp -p srx` tests and concrete per-file assertions. |
| `SRX-M6` | Resolved | Consolidated native `[surface]` parsing in `srx-kernel` (`toml_edit`); kept `UserSurfaceConfig` a pure-data DTO. |
| `SRX-N1`..`SRX-N4` | Resolved | Routed pause chips to `MorphPopover`/`TransientStatusToast`, prefixed `ConfigLayer::UserGlobal`, glossed terms, and dropped passive prefixes. |

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Report |
| :--- | :--- | :--- | :--- |
| [`2612.22547v1`](https://arxiv.org/abs/2612.22547v1) | `threat` | [editor](../research/editor.md) | Grounds `SRX-B4` and `SRX-M1` plugin/repo lockdown under `INV-SURF-02`. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Grounds `SRX-B1` and `SRX-B2` Track A minimality and `K-INV-15` isolation. |
