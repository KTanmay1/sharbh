# ADR-0055: Track A Graphics Policy, Live OrgMdm Surface Wiring, and Confined Shader Path Guard

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2027-01-01`
* **Scope:** Track A `Gfx-M1` opacity policy, `INV-SURF-02` lockdown, live `FsMdmPolicyLoader` surface wiring, `K-INV-15` wall checks, and confined `Gfx-M2` user shader path guard (`srx-sys`, `srx-kernel`, `srx-ui`, `srx`, `srx-xtask`).

## Context

Stock `gpui = "=0.3.0"` uses `BGRA8Unorm` SDR output, allocates `0 B` of offscreen targets, and provides no post-process shader hook. Track A needs clear policy rules for Zone 2 chrome opacity, enterprise `OrgMdm` locks, and future `Gfx-M2` shader ingestion without linking Track B crates ([ADR-0009](./0009-shulini.md)).

Proposed [ADR-0021](./0021-morph.md) remains untouched. This record captures accepted decisions from [design/graphics.md](../design/graphics.md) and Wave 2 runtime wiring.

## Decision

1. **Zero-fork Track A opacity policy (`Gfx-M1`):** Use integer `chrome_opacity_pct` (`0..=100`) for Zone 2 (`Chrome`) inside flat `[surface]` tables. Keep Zone 1 (`MainStage`) opaque (`alpha = 1.0`). Keep Windows and Linux at `<= F3` opaque until [Prangri](https://github.com/Tantrh/prangri/blob/main/design/graphics.md) leaves land. Keep `PartialConfig` unchanged so older binaries downgrade safely.
2. **Close `INV-SURF-02` repo filters:** Reject `[surface]`, `[graphics]`, and `[shader]` in repo `.srx/config.toml`, repo `.srx/plugins.toml`, and `plugin.toml`. Preserve monotonic tighten-only precedence across `ConfigLayer 0..=4`.
3. **Live `OrgMdm` surface wiring:** Add `extract_mdm_surface_toml` and `resolve_surface_config_with_os_mdm` in `srx-kernel`. `FsMdmPolicyLoader::load_org_policy()` enforces JSON policy objects only; `extract_mdm_surface_toml` parses JSON objects or direct TOML strings up to `MAX_ORG_MDM_POLICY_BYTES` and rejects decoded control or invisible characters. Wire `FsMdmPolicyLoader::os_default()` into `srx-ui` and `srx doctor`. Clamp `requested_profile` against `org_mdm_max_fidelity` whenever present. Fail closed on load, signature, symlink, permission, or parse errors. Set `safe_graphics = true`, `flat`, `opaque`, `org_mdm_min_opacity_pct = Some(100)`, `org_mdm_disable_low_contrast_opt_in = Some(true)`, and `100%` opacity. Set `clamp_reason` to `"org_mdm_load_error"` on loader failure and `"org_mdm_malformed"` on payload parse failure.
4. **Honest yield telemetry:** Keep `CMD_UI_PRESSURE_PUSH` (`0x032A`) advisory with zero `ACK`. Report `reclaimed_bytes = 0` in `CMD_UI_EFFECTS_YIELD` (`0x032B`) on stock GPUI. Scrub diagnostics per `K-INV-12` and redact `<HOME>` per `INV-SURF-25`.
5. **Confined user shader path guard (`Gfx-M2`):** Add `load_confined_user_shader` in `srx-kernel::shader_path` with `MAX_USER_SHADER_BYTES = 16_384`. On Unix, walk dirs via `srx_sys::read_confined_private_file_unix` with `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and `fstat` every fd. Reject `nlink != 1`, wrong UID, dir masks `0o6022`/`0o6077`, and leaf mask `0o7077`. Reject temp dirs (`/tmp`, `/var/tmp`, `/private/tmp`, `/dev/shm`, `/var/folders`, `/private/var/folders`), traversal, and repo-root overlap. On Windows, check reparse flags and `verify_windows_admin_owned_handle`. On other platforms, fail closed. Compare 64-char lowercase `BLAKE3` digests with `subtle::ConstantTimeEq`.
6. **Track A isolation (`K-INV-15`):** Keep `wgpu`, `naga`, and Track B crates out of `srxd`, `srx-kernel`, `srx-store`, `srx-sys`, and `srx-web`. Defer `SrxShaderPack` compilation and [Shulni-FX](https://github.com/Tantrh/shulni/blob/main/design/rfc-shaders.md) execution to Track B `Gfx-M2`/`Gfx-M3`.

## Consequences

* **Positive:** Closes live `OrgMdm` surface enforcement and shader path confinement in pure Rust with `#![forbid(unsafe_code)]`, zero new external Cargo dependencies, and zero Track B edges.
* **Trade-off:** Custom shaders, HDR swapchains, and real GPU fence drains wait for Track B `Gfx-M2` and `Gfx-M3`.

## Alternatives Considered

* **Fork `gpui_platform_*` in Track A:** Rejected to avoid three-OS vendor patch debt and duplication with Prangri.
* **Float `0.0..=1.0` opacity keys:** Rejected to match existing `level_pct: Option<u8>` integer bounds.
* **Ship dead shader/HDR plumbing in `Gfx-M1`:** Rejected because stock GPUI has no shader hooks or offscreen targets.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Decision |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Response-time thresholds ground live `0 px shift` chrome updates. |
| [`10.1109/TVCG.2009.113`](https://doi.org/10.1109/TVCG.2009.113) | `adopt` | [editor](../research/editor.md) | Color vision deficiency model grounds opaque Zone 1 in Track A. |
| [`10.1518/001872097778543886`](https://doi.org/10.1518/001872097778543886) | `threat` | [agents](../research/agents.md) | Automation complacency grounds opaque Zone 0 and visible clamp notices. |
| [`2612.22547v1`](https://arxiv.org/abs/2612.22547v1) | `threat` | [editor](../research/editor.md) | Extension risk grounds blocking `[graphics]` and `[shader]` in repo and plugin configs. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Control breakdowns justify explicit requested versus effective opacity and fail-closed MDM locks. |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Microkernel minimality grounds keeping `srxd` and `srx-kernel` free of GPU crates. |

## Verification

* `cargo test -p srx-kernel --test kernel` verifies `resolve_surface_config_with_os_mdm`, `INV-SURF-02`, and `OrgMdm` fail-closed clamping.
* `cargo test -p srx-kernel --test shader_path` verifies `load_confined_user_shader` confinement, mode, symlink, repo-root, size, and `BLAKE3` checks.
* `cargo test -p srx --bin srx graphics_doctor_summary` and `cargo test -p srx-ui --test ui gfx_m1` verify doctor scrubbing and `Gfx-M1` invariants.
* `cargo xtask gui wall`, `cargo xtask docs check`, and `cargo xtask research audit-citations` verify `K-INV-15`, doc sync, and citation integrity.
