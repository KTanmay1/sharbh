# Minimal Canvas and Adaptive FX Design

* **Author:** Sarvex ☠ Jatasra
* **Date:** 2026-12-31
* **Version:** `0.0.1`
* **Status:** Implemented (Stages 1–4 Shipped: `fb4977a3e`, `ADR-0051`, Stage 3 `chrome.rs`, Stage 4 `99ad915bf`)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Consolidated Review](./reviews/canvas/consolidated_review_report.md) | [Pure-Canvas Contract](./minimal.md) | [Workbench Design](./workbench.md) | [Morph Design](./morph.md) | [Core Principles](../principles/README.md) | [P-14 Ergonomics](../principles/ergonomics.md) | [Brand Design](../brand/DESIGN.md) | [Iconography](../brand/ICONOGRAPHY.md) | [Surfaces Spec](../specs/surfaces.md) | [Feature Freeze](../features/freeze.md) | [ADR-0001](../adr/0001-ui.md) | [ADR-0021](../adr/0021-morph.md) | [ADR-0030](../adr/0030-quota.md) | [ADR Index](../adr/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary and Milestone Taxonomy

### Core Terms

| Term | Definition |
| :--- | :--- |
| `F0`–`F5` | Six fidelity tiers: `F0` `Plain`, `F1` `Solid`, `F2` `Flat`, `F3` `Balanced`, `F4` `Layered` (native vibrancy), and `F5` `Optical` (Phase-B shaders). |
| `M-01` | Precedence rule in [principles/README.md](../principles/README.md): `Rank 1` overrides `Rank 4` at runtime. |
| `P-12` / `P-13` | Headless UI seam principle (`P-12`) and airgap local inference memory rule (`P-13`). |
| `Dormant0Hz` | Idle render state with zero frame ticks and zero wakeups per minute. |
| `SafetyCapsule` | Opaque Zone 0 approval sheet with `500 ms` dwell guard and `Esc` immunity (`VER-SURF-27`). |
| `ThreadFirst` / `IdeFull` | Quiet conversation-first workspace layout vs. full multi-pane editor layout. |
| `AirgapLocal` | Default network tier that permits loopback traffic and blocks internet egress. |
| `BYO` / `Interop` | Optional external agent CLI or subscription invoked under confinement. |
| `shunya-dark` / `hc-*` | Pure-black OLED theme (`#000000`) and high-contrast accessibility themes (`>= 7.0:1`). |
| `SrxCapRing` | Bounded diagnostic ring in `crates/srx-kit/src/mcp_host.rs` with a pinned startup slot. |
| `two-halves` | Detector check that passes one clean control and catches one planted defect. |
| `T1` | Highest verified research tier in [research/protocol.md](../research/protocol.md). |
| `CSD` / `HTMAXBUTTON` | Client-side window decorations and Windows 11 hit-test result for Snap Layouts. |
| `PTY Raw Lock` | Terminal mode that forwards keys directly to the child shell until `Shift+Esc`. |

### Milestone and Track Alignment

| Label | Meaning |
| :--- | :--- |
| `Track A` / `Track B` | Pure-Rust Sharbh ADE (`Track A`) vs. external `Prangri` GUI toolkit (`Track B`). |
| `Phase 0` | Hardware measurement gate in [ADR-0021](../adr/0021-morph.md) across macOS, Linux, and Windows. |
| `Phase A (v0.1.0)` | Stock GPUI `0.3.0` Adaptive FX and minimal canvas with zero new vendor forks. |
| `Phase B (v0.2.0+)` | Custom multi-pass Dual Kawase shaders and reclaimable `OffscreenTargets`. |
| `Stages 1–4` | Sequential implementation slices in this document (Stage 1 ships standalone). |
| `Checkpoint 0D` | Multi-surface desktop gate; macOS windowed traffic-light hide stays deferred past it. |

---

## Overview

This document defines the desktop icon-first addendum to [design/minimal.md](./minimal.md) and Adaptive FX fixes for Sharbh Desktop (`srx-ui`). It records decisions after the five-stage EGM review in [consolidated_review_report.md](./reviews/canvas/consolidated_review_report.md). [design/minimal.md](./minimal.md) already shipped `ChromePosture` (`Canvas`, `Quiet`, `Pinned`), `EphemeralSurfaceMask`, `Zone0PinReason`, and `FocusRestoreStack` across six surfaces (`Phases 1–5`). This document does not add a duplicate `ChromeMode` enum; Stages 2–4 extend `ChromePosture` on desktop. When Stage 3 finishes, normative desktop chrome rules fold into [design/workbench.md](./workbench.md) (single desktop authority), and this document converts to a historical pointer like [design/shell.md](./shell.md).

First, Sharbh fixes live Adaptive FX defects (`F2` to `F4`, keeping `F5 Optical` gated behind Phase B) on stock GPUI `0.3.0` with zero vendor edits; Stage 1 shipped in `fb4977a3e`. Second, Sharbh adopts a **Nominal-Quiet / Anomaly-Loud** minimal canvas for pointer desktops. At rest in the nominal safe basin, the bottom `StatusBar` stays at `0 px` and the top bar shows two quiet anchor glyphs. Non-nominal security, consent, egress, capture, or error states expand explicit opaque Zone 0 text-and-icon capsules. Secondary actions move to `Cmd+Shift+P`, `Cmd+K` (outside editors), `FocusRegionRing` (`F6`), and edge hover.

---

## The Problem

Four verified failures block a minimal desktop interface with working Adaptive FX:

1. **Text-heavy window chrome (`crates/srx-ui/src/gpui/chrome.rs`):** Over 30 persistent words pack the `40 px` top bar and `24 px` bottom bar. Items include a `320 px` search box, duplicate `Files`/`Diff`/`Term` triggers, `"0 pending"`, obsolete `status-zed-agent` and `status-zed-delta` chips, and ambient telemetry. `thread.rs` and `code.rs` add secondary toolbars.
2. **Six live Adaptive FX defects (fixed in Stage 1 `fb4977a3e` where noted):**
   * `DesktopShell::new` (`crates/srx-ui/src/shell.rs`) previously set `MorphSliderState` to fixed `auto: false` and `FidelityProfile::Flat` at boot (now `auto: true` on `origin/main`).
   * `resolve_native_window_background` (`crates/srx-ui/src/gpui/window.rs`) mapped `requested_profile = None` (`auto`) to `Flat`, then latched `WindowBackgroundAppearance::Opaque` (fixed in `fb4977a3e` to map `None` to `FidelityProfile::Layered`).
   * `restore_surface_preferences` (`crates/srx-ui/src/gpui/state/preferences.rs`) now restores `profile`, `level_pct`, and `backdrop_mode`, while `run_native_window_with_fonts` (`gpui/window.rs`) now reads saved `UserSurfaceConfig` before window creation (`fb4977a3e`). `set_ui_density` still persists full surface fields via `persist_surface_preferences`.
   * `set_morph_slider` (`shell.rs`) re-seeded `MorphPolicyEngine` only at `now_ms == 0`. Runtime clicks stalled behind `STABILITY_STEP_UP_MS = 5_000 ms` active-frame hysteresis that never ticks at `Dormant0Hz` (fixed in `fb4977a3e` via `apply_manual_slider_step`).
   * `DesktopShell::refresh_host_probes` (`shell.rs`) previously replaced `host_snapshot` wholesale instead of merging `RawHostProbes` (fixed in `fb4977a3e` via `merge_host_probes_into_snapshot`). `crates/srx-sys/src/hardware.rs` (`parse_macos_pmset_power`) already detects macOS AC, Battery, and LowPower via `pmset -g batt`.
   * The root container (`gpui_app.rs`) filled opaque `bg_canvas` across `size_full()`, which hid OS vibrancy (fixed in `fb4977a3e`: transparent `#sharbh-desktop-root` under `blur_enabled`, opaque `#center-stage`). `gpui/daemon_bridge.rs` already polls `subscribe_ui_pressure` off-thread. `MorphPolicyEngine::evaluate` skips `from == to`, and `SrxCapRing::record_morph_startup` is write-once (addressed in `fb4977a3e` via `update_morph_clamp_diagnostic` and startup-after-evaluate ordering).
3. **Window-drag and shortcut defects:** `chrome.rs` sets `WindowControlArea::Drag` on the outer titlebar container instead of a spacer child. `gpui_app.rs` omits `!shift` on `Cmd+P`, so `Cmd+Shift+P` opens QuickOpen instead of the Command Palette. Native macOS `NSWindowButton` traffic lights reside in unvendored `gpui_platform_macos = "=0.3.0"`, not `vendor/gpui_platform_apple`.
4. **Governance and test gaps:** [brand/ICONOGRAPHY.md](../brand/ICONOGRAPHY.md) §4 and [specs/surfaces.md](../specs/surfaces.md) `INV-SURF-13` require text on every icon. [ADR-0030](../adr/0030-quota.md) still lists the retired quota sidecar and ambient pill. Eleven tests in `crates/srx-ui/tests/journeys_desktop.rs` and `journeys/generated/contracts.json` assert static resting selectors.

---

## Goals

* **Ship Stage 1 FX fixes cleanly:** Boot `auto: true`, merge `refresh_host_probes()` off-thread, fix `OrgMdm` pre-window precedence, step manual slider edits immediately, wire `UiPressureSubscriber`, and record deduplicated boot clamp verdicts in `SrxCapRing`.
* **Enforce Nominal-Quiet / Anomaly-Loud chrome:** Keep `StatusBar` fixed at `0 px` in `ThreadFirst` nominal state and `24 px` in `IdeFull` or `chrome_mode = "labeled"`. Show two quiet anchor glyphs at rest. Render all hover, `F6`, and Anomaly-Loud capsules out-of-flow inside the overlay layer so zero `SIGWINCH` or vertical shift occurs.
* **Preserve `Rank 1` safety visibility:** Expand explicit Zone 0 text-and-icon capsules for every non-nominal trust, confinement, approval, egress, capture, breaker, disconnect, or quota-rotation alert. Exempt Zone 0 safety text from idle word-count bounds.
* **Guarantee keyboard and `WCAG 2.2` access:** Make chrome a landmark inside `FocusRegionRing` (`F6` / `Shift+F6`) instead of hijacking `F6`. Fix `Cmd+Shift+P` (`!shift` on `Cmd+P`). Meet SC `1.4.13`, `2.1.1`, and `2.5.8` (`>= 24x24 px` targets, `150 ms` open / `300 ms` close hysteresis, `Esc` dismiss). Provide user-global `chrome_mode = "minimal" | "labeled"` locked by `INV-SURF-02`.
* **Use zero new vendor forks:** Keep `vendor/gpui_platform_apple` and `gpui_platform_macos` untouched in Phase A. Keep native macOS traffic lights visible in windowed mode. Keep Windows 11 `WindowControlArea::Max` mounted with visible low-chroma ink (`>= 3:1`, `HTMAXBUTTON` active) and hide `Min`/`Close` until instant `0 ms` caption-zone wake. Emit zero buttons on Linux tiling WMs via `window.window_decorations()`.
* **Keep `workbench-layout.v2.json` byte-compatible:** Store `[surface]` preferences in `~/.config/srx/config.toml` through hand-written TOML helpers and `srx-kernel::parse_surface_config_layers`.
* **Gate desktop chrome with exact thresholds:** Measure `window_chrome_words <= 2`, `pane_toolbar_words == 0` in `ThreadFirst`, and `canvas_ratio_bps >= 9_300` (`>= 93%`) at `1360x860`, `100%` scale, nominal idle state.

---

## Non-Goals

* Phase A does not vendor or fork `gpui_platform_macos = "=0.3.0"`.
* Phase A does not edit `vendor/gpui_platform_apple/` (reuses `crates/srx-sys/src/hardware.rs` instead).
* Phase A does not add Objective-C or AppKit swizzles or private SPIs ([features/freeze.md](../features/freeze.md) §12, `P-12`).
* Phase A does not flip `CAMetalLayer.setOpaque()` mid-session on open windows.
* Phase A does not ship multi-pass Dual Kawase fragment shaders; those stay in Phase B (`v0.2.0+`).
* Phase A does not link `anomalyco/rune` or port `rune-motion`.
* Phase A does not add IEEE float spring math to integer-deterministic `crates/srx-kit/src/morph.rs`.
* Phase A does not modify `crates/srx-web/src/ui.rs` or `crates/srx-tui/src/` (deferred until desktop proves out; keeps `srx-web` `0 B` JS SC `1.4.13` risk out of scope).
* Phase A does not add a 45th crate or a new `srx-kit/src/chrome.rs` module.
* Phase A does not hide controls on `--kiosk-tv` (`INV-SURF-10`) or touch-only devices.

---

## Locked Design Decisions (Open Questions Closed)

* **Open Question 1 — `code.rs` toolbar scope (Closed):** Scope the `window_chrome_words` CI gate strictly to window chrome in `ThreadFirst` (`code.rs` is not mounted at rest there). Remove the obsolete `zed_agent` chip from `code.rs` and project `code.rs` labels through `ChromeMode` (`Minimal` = icons with tooltips plus Anomaly-Loud file status like `Read-Only` or `Conflict`; `Labeled` = icons with short text).
* **Open Question 2 — Cold-start `Restricted` posture (Closed):** Treat passive `Restricted` trust (zero rejected repo overrides, zero blocked actions) as part of the fail-closed nominal safe basin (quiet `shield` anchor glyph with `AccessKit` name `"Workspace trust restricted"`). Escalate to an explicit Anomaly-Loud capsule (`"Restricted · N overrides blocked"` or `"Trust required"`) whenever `INV-SURF-02` rejects repo keys or an action hits a trust block.

---

## Critical User Journeys (CUJs)

### CUJ 1: Nominal Safe-Basin Canvas and Anomaly-Loud Escalation

* **Given:** `srx-ui` boots in `ThreadFirst` inside an idle repo under `AirgapLocal`, `Restricted` with zero rejected overrides, `0` pending approvals, `Local` backend, and zero radio alerts.
* **When:** The window sits at rest, then switches to `Cloud`, hits an `INV-SURF-02` denial, or receives a `Tier-3` approval request.
* **Then:** At rest, `StatusBar` occupies `0 px` and the top bar shows two quiet anchor glyphs (`sharbh-shield` posture glyph and `search` palette glyph). On departure, an out-of-flow Zone 0 capsule expands explicit text (`Cloud`, `Restricted · N blocked`, or `Approve 1 · Alt+A`) with zero `SIGWINCH` or layout shift. An active `SafetyCapsule` stays opaque and `Esc`-immune (`VER-SURF-27`).

### CUJ 2: Keyboard, `AccessKit`, and `chrome_mode = "labeled"` Parity

* **Given:** A keyboard-only or VoiceOver user runs `srx-ui` with `chrome_mode = "minimal"`.
* **When:** The user cycles `F6` / `Shift+F6` onto the chrome landmark, presses `Cmd+Shift+P`, presses `Esc`, or sets `chrome_mode = "labeled"` in `~/.config/srx/config.toml` while an untrusted `.srx/config.toml` attempts an override.
* **Then:** Focusing the chrome landmark reveals icon controls with `AccessKit` labels, shortcut hints, and `>= 24x24 px` targets. `Esc` clears the reveal and returns focus to the prior pane. `Cmd+Shift+P` opens the Command Palette outside `PTY Raw Lock`. `chrome_mode = "labeled"` pins `StatusBar` at `24 px` and shows text labels. `INV-SURF-02` rejects the repo override.

### CUJ 3: Auto-On Adaptive FX Boot, Manual Step-Up, and `P-13` Yield

* **Given:** A `<= 144 Hz` macOS Metal host with `>= 24 GiB` RAM, `reduced_motion = false`, and `reduced_transparency = false`.
* **When:** `srx-ui` boots with default `auto: true`, the user clicks `F2 Flat` in `MorphPopover`, or `srxd` pushes `UiPressurePush { llm_active: true }` over `UiPressureSubscriber`.
* **Then:** Synchronous Tier-0 checks verify eligibility before `cx.open_window(...)` and latch `WindowBackgroundAppearance::Blurred`. Tier-1 `refresh_host_probes()` merges RAM and `pmset` AC power off-thread without clobbering GPU/display fields. `MainStage` stays opaque while Zone 2 chrome strips show scrim-clamped vibrancy. Manual slider changes step immediately via `apply_manual_slider_step` within `350 ms` rate limits. `SrxCapRing` logs deduplicated clamp verdicts even when `from == to`.

### CUJ 4: Cross-OS Compositor-Native Window Chrome

* **Given:** Users run `srx-ui` on Windows 11, Linux Sway/Hyprland (tiling), and macOS windowed or fullscreen mode.
* **When:** Users hover the Windows 11 top-right corner, open a Linux tiling split, or focus another window on macOS.
* **Then:** Windows 11 keeps `WindowControlArea::Max` mounted with visible low-chroma ink (`>= 3:1`, `HTMAXBUTTON` Snap Layouts work) while `Min`/`Close` wake at `0 ms` on caption-zone entry (zero invisible `HTCLOSE` click trap). Linux tiling WMs emit zero buttons via `window.window_decorations()`. macOS retains native traffic lights in windowed mode, adds a clickable top-corner anchor in fullscreen, and keeps a `min_w(px(80.0))` drag spacer. Active focus displays on the `1 px` outer hairline.

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
  Cfg["OrgMdm + UserGlobal + Repo (.srx/config.toml)"] --> Kernel["srx-kernel (parse_surface_config_layers, INV-SURF-02)"]
  Sys["srx-sys::hardware (Tier-0 Sync + Tier-1 pmset/RAM)"] --> Shell["srx-ui DesktopShell"]
  Push["srxd to UiPressureSubscriber (Dedicated Thread)"] -->|"WorkerWakeupFn"| Shell
  Kernel --> Shell
  KitShell["srx-kit::density and shell (ChromePosture, Zone0PinReason, ToolId)"] --> Shell
  Morph["srx-kit::morph (MorphPolicyEngine, Integer Golden Parity)"] --> Shell
  Shell --> Main["Zone 1: Opaque MainStage + Local Ink Cushions"]
  Shell --> Z2["Zone 2: Chrome Strips (effect_mix_bps Scrim)"]
  Shell --> Z0["Zone 0: SafetyCapsule, UndoToast, StatusToast"]
  Shell --> Win["Compositor Chrome (macOS Native / Win11 Max / Linux Client)"]
  Shell --> Anim["GPUI AnimationExt::with_animation (max 200 ms to Dormant0Hz)"]
  Morph --> Ring["SrxCapRing (mcp_host.rs, Deduplicated Clamp Slot)"]
```

### 1. Lean Reuse in `crates/srx-kit/` (Extend `ChromePosture`, Zero New `chrome.rs`)

[design/minimal.md](./minimal.md) already shipped `ChromePosture` (`Canvas`, `Quiet`, `Pinned`), `EphemeralSurfaceMask`, `Zone0PinReason`, and `FocusRestoreStack` in `crates/srx-kit/src/density.rs`. Do not add a duplicate `ChromeMode` enum or a new `srx-kit/src/chrome.rs` module. Do not duplicate `ActionEntry`, `MenuItemEntry`, `ToolId`, `ToolBadgeCounts`, or `OverlayDispatcher`:

* **`crates/srx-kit/src/density.rs` and `shell.rs`:** Map nominal icon-first desktop chrome to `ChromePosture::Canvas` / `Quiet` and always-labeled desktop chrome to `ChromePosture::Pinned`. Add any missing `Rank 1` escalation flags onto `Zone0PinReason` alongside existing `ToolBadgeCounts`: `cloud_egress`, `byo_proxy_injected`, `egress_best_effort_or_none`, `elevated_autonomy` (`SupervisedWave` / `DarkFactory`), `sandbox_tier3_worktree`, `pending_approvals`, `open_gate_count`, `tainted_context`, `plugins_safe_mode`, `voice_or_av_live`, `circuit_breaker_open`, `daemon_disconnected`, `quota_draining_or_429`, `rejected_repo_keys_count`, `restricted_trust_blocked`, and `blocking_error`.
* **Single chrome authority:** Route existing `ZenModeState` (`workbench.rs`) and `DesktopShell::distraction_free` through one helper instead of maintaining three overlapping booleans.
* **No CI oracle in runtime `srx-kit`:** Place `RestingChromeMetrics` (`window_chrome_words`, `pane_toolbar_words`, `safety_exempt_words`, `canvas_ratio_bps`) in `crates/srx-ui/tests/` or `crates/srx-drive/src/gates.rs`, never inside `srx-kit` (which compiles into `srx-mobile` and `srx-web`).

### 2. Minimal Resting Chrome, Overlay Isolation, and Input Precedence (`srx-ui`)

* **Resting `ThreadFirst` layout (`crates/srx-ui/src/gpui/chrome.rs`):** Keep `PartRegion::StatusBar` structurally fixed at `0 px` in `ThreadFirst` (`minimal`) and `24 px` in `IdeFull` or `labeled`. Remove the `320 px` search text box, duplicate `Thread`/`IDE` and `Terminal`/`Review`/`Files` pills, `"0 pending"`, and obsolete `status-zed-agent` and `status-zed-delta` chips.
* **Two resting anchor glyphs:** Place one `sharbh-shield` posture anchor glyph (opens `MorphPopover` / posture summary popover on click) and one `search` palette glyph (opens Command Palette on click) at `28x28 px` (`>= 24x24 px` SC `2.5.8` floor). Reserve a `min_w(px(80.0))` + `flex_shrink_0()` `WindowControlArea::Drag` spacer child off the outer titlebar container (`chrome.rs`). Overflow secondary Anomaly-Loud pills into a compact `"+N"` popover when narrow (`880x560`).
* **Out-of-flow transient overlay (zero `SIGWINCH`):** Render hover reveals, `F6` chrome-landmark reveals, and Anomaly-Loud Zone 0 pills in an absolutely positioned overlay layer so `MainStage`, `ComposerView`, and `TerminalDock` suffer zero flex resize or `SIGWINCH`. Reuse `OverlayDispatcher` z-order and `Esc` precedence: `SafetyCapsule` (`Esc`-immune, `500 ms` dwell) `>` `UndoToast` (`10 s`, `Esc`-immune) `>` `TransientStatusToast` (`3 s`, `Esc`-dismissible, carries `view.status_message` plus `ThrottledA11yAdapter`). Defer child `Entity<EdgeChromeOverlay>` extraction until `workbench.md` child entities land or profiling shows chrome hover exceeds frame budget.
* **Multi-modal reveal without modifier-hold traps:** Drop `ModifierPreview` (avoids Sticky Keys, `Option` dead keys, `Alt+A`, and `PTY Raw Lock` collisions). Provide: (a) `8 px` edge hot-zone with `150 ms` open / `300 ms` close hysteresis (hoverable and `Esc`-dismissible per SC `1.4.13`; macOS fullscreen keeps a clickable top-corner anchor instead of a blind top hot-zone), arbitrating with `workbench.md`'s horizontal session strip under one top-edge controller; (b) `FocusRegionRing` (`F6` / `Shift+F6`) landmark stop that pins chrome open until `Esc` or blur; and (c) `chrome_mode = "labeled"`.
* **Shortcut precedence (`gpui_app.rs`):** Add `!shift` to `Cmd+P` outside `TerminalLive` so `Cmd+Shift+P` / `Ctrl+Shift+P` opens the Command Palette. In `InputTarget::TerminalLive`, keep `PTY Raw Lock` forwarding `Ctrl+Shift+P` to the PTY until `Shift+Esc`, and bind `Cmd+Shift+P` on macOS to open the palette cleanly.
* **Compositor-native cross-OS window chrome:**
  * **macOS (Phase A):** Retain native `TitlebarOptions { appears_transparent: true, traffic_light_position: Some(...) }` with zero `gpui_platform_macos` fork.
  * **Windows 11:** Keep `WindowControlArea::Max` mounted with visible low-chroma ink (`>= 3:1` SC `1.4.11`, preserving `HTMAXBUTTON` Snap Layouts). Mount `Min` and `Close` with `0 ms` wake upon caption-zone pointer entry so no invisible `HTCLOSE` click trap exists. Note Windows `SM_CONVERTIBLESLATEMODE` and `SPI_GETHIGHCONTRAST` fallback checks.
  * **Linux:** Query `window.window_decorations()` and render CSD caption widgets (`Min`, `Max`, `Close`) only under `Decorations::Client`. Omit buttons on Wayland tiling compositors and honor X11 tiling/SSD rules.
  * **Focus cue:** Show active window focus on the `1 px` outer perimeter hairline (`pane_border_ref` / `zone1_accent_border_ref`).

### 3. Six-Defect Adaptive FX Remediation and Pre-Window Probe Split

1. **Auto-on boot (`shell.rs`, `density.rs`):** Initialize `MorphSliderState::default()` (`auto: true`). Set `MinimalShellState::default()` (`const fn`, `crates/srx-kit/src/density.rs`) to static `FidelityProfile::Balanced` and add `MinimalShellState::with_fidelity(profile)`.
2. **Pre-window layered config (`srx-kernel`, `main.rs`, `gpui_app.rs`):** Route boot configuration through `srx-kernel::parse_surface_config_layers(org_mdm, user_global, repo)` so `ConfigLayer::OrgMdm (4)` caps apply before `cx.open_window(...)`. Change `SurfaceConfig::default().profile` and `explain_defaults()` (`config.rs`) from `"flat"` to `"auto"`. Add `org_mdm_locked_chrome_mode` (`tighten-only`). Change CLI `backdrop_mode` in `run_native_window_with_morph_level` to `Option<BackdropMode>` so default `Auto` obeys `CLI > SRX_RENDER_PROFILE > config.toml > Auto`.
3. **Synchronous Tier-0 vs. async Tier-1 probes (`srx-sys/src/hardware.rs`, `backend.rs`, `shell.rs`):**
   * Run fast synchronous Tier-0 checks before `cx.open_window(...)`: OS `reduced_transparency`, `OrgMdm`, remote/SSH/RDP env, `total_ram_bytes >= 24 GiB` (`16 GiB` UMA guard per `design/morph.md` CUJ 4), and platform blur support (Phase A `F4` vibrancy scoped to macOS Metal; Windows/Linux fail closed to `<= F3` until verified `K-INV-15` probes land; remove hardcoded `cfg!(target_os = "macos")` at `gpui_app.rs` in favor of probe capability).
   * Call `refresh_host_probes()` off-thread immediately after Frame 0 to run `srx-sys` `detect_host_probes()` (reusing existing `parse_macos_pmset_power()` — zero `vendor/gpui_platform_apple` edit). Fix `refresh_host_probes()` to merge `RawHostProbes` fields without overwriting GPUI-populated display, GPU, thermal, and accessibility fields.
4. **Hand-written TOML persistence (`morph.rs`, `gpui_app.rs`, `srx-tui/src/runtime.rs`):** `UserSurfaceConfig` derives only `Copy` (zero `serde`). Derive `Copy` on `ChromeMode` and update all three hand-written TOML functions (`read_user_global_surface_config_from_text`, `update_surface_config_toml_edit`, `update_surface_config_toml`) plus `srx-tui/src/runtime.rs` struct literals. Add `persist_surface_patch(&self, patch: UserSurfaceConfig)` so changing `density` never writes `profile = "flat"`.
5. **Manual step-up preserving `Prangri` golden parity (`morph.rs`, `shell.rs`):** Keep `STABILITY_STEP_UP_MS = 5_000 ms` inside `evaluate()` for automatic recovery and all 20 `canonical_golden_vectors_yaml` cases (plus `30` curated `Prangri` conformance vectors). Add `MorphPolicyEngine::apply_manual_slider_step(...)` so explicit slider clicks step immediately within safety and hardware guards (shipped in `fb4977a3e`).
6. **Optical zone rules, `UiPressureSubscriber`, and deduplicated diagnostics (`gpui_app.rs`, `daemon.rs`, `tokens.rs`, `mcp_host.rs`):**
   * **Zone 1 (`MainStage`, editors, threads):** Keep opaque (`alpha = 1.0`) or local linear-light ink contrast cushions. Apply Levien analytical SDF `BoxShadow` (`shaders.metal:493-588`, `0 B` offscreen VRAM, capped at `<= 4` concurrent shadowed floating sheets and `blur_radius <= 16 px`, disabled on dense `IdeFull` splits at `>= 240 Hz`).
   * **Zone 2 (chrome strips only):** Paint `effect_mix_bps` alpha-scrim curtain: `F2 Flat` (`0 bps`, `blur_enabled = false`) = opaque `bg_canvas`; `F3 Balanced` (`5_000 bps`, `blur_enabled = false`) = opaque `bg_recessed` + `1 px` hairline + subtle shadow; `F4 Layered` (`blur_enabled = true`) = linear-light scrim (`zone2_scrim_alpha_min`, reusing `zone1_scrim_alpha_min_palette` math without double-compositing under Zone 1 cushions). `F5 Optical` stays gated behind Phase B (`v0.2.0+`). Clamp `alpha = 1.0` on `shunya-dark` (`TrueBlackOled`, NOT all OLED panels) and `hc-*`. State explicitly that Phase-A curtain transitions reclaim `0 B` of OS compositor blur bandwidth (`reclaimed_bytes == 0`).
   * **Zone 0 (`SafetyCapsule`, Anomaly-Loud capsules, `UndoToast`, `TransientStatusToast`):** Draw last at `alpha = 1.0`, zero blur.
   * **Pressure loop (`daemon.rs`):** Wire existing `DesktopDaemonClient::spawn_ui_pressure_subscriber()` (`UiPressureSubscriber`, dedicated push thread, never blocking `DaemonWorker`) with a `WorkerWakeupFn` callback, exponential reconnect backoff, local `srx-sys` fallback, and async `UiEffectsYieldAck` reporting through `DaemonWorker`.
   * **Deduplicated boot clamp diagnostics (`morph.rs`, `mcp_host.rs`, `srx`):** Replace write-once startup drop by adding an explicit `update_morph_clamp_diagnostic` slot in `SrxCapRing` (`crates/srx-kit/src/mcp_host.rs`) keyed by `(requested_profile, effective_profile, clamp_reason, probe_health_mask)` with a saturating `suppressed_duplicates: u32` counter so `60–540 Hz` frames never flood the 10-entry transition ring. Export it in `srx doctor --json`.
   * **Finite-horizon animation (`GPUI AnimationExt`):** Reuse stock GPUI `AnimationExt::with_animation` (`<= 200 ms` damped easing, `0 ms` instant snap under `reduced_motion || profile <= Flat || window_dormant || PressureLevel::Critical`). Fix `active_pacing_tier()` so `!connected` does not block offline transitions. Cancel active animations on blur/hide so `DisplayLinkFrames::end_frame()` (macOS) and swapchain idle loops (Windows/Linux) drop immediately to `Dormant0Hz`.

### 4. Governance Reconciliation and Schema Alignment

* **`adr/0051-chrome.md` (Accepted):** Amends accepted `ADR-0001`, accepted `ADR-0030` (retiring legacy quota sidecar writes and always-on ambient pill), and `P-14` (`principles/ergonomics.md` with verified `T1` citations). Does **not** cross-amend `Proposed` [ADR-0021](../adr/0021-morph.md), keeping Phase-0 hardware holds intact. (`adr/0031-federation.md` through `adr/0050-checkers.md` already exist on `origin/main`.)
* **Unified `[surface]` schema:** Consolidate keys across [specs/surfaces.md](../specs/surfaces.md) §3.3, [design/workbench.md](./workbench.md) (`tabs_orientation`, `tabs_auto_hide`, `send_on_enter`, `gestures_enabled`), [design/morph.md](./morph.md) (`profile`, `level_pct`, `backdrop_mode`, `max_refresh_hz`), and `chrome_mode` (`"minimal" | "labeled"`). Update [specs/surfaces.md](../specs/surfaces.md) §4 `INV-SURF-13` (partition mandatory text on status/Rank 1 states from pointer-GUI idle action icons).
* **Retired quota sidecar:** Remove I/O call sites in `gpui_app.rs` (`load_or_default_quota_panel_file`, `persist_quota_panel`), `chrome.rs` (`persist_quota_panel`), and `state.rs`/`lib.rs` (retain read-only struct compatibility if needed for legacy files on disk).

---

## Risks, STRIDE, and FMEA

| Risk or Threat | Class / STRIDE | Failure Mode | Mitigation |
| :--- | :--- | :--- | :--- |
| Untrusted repo `.srx/config.toml` hides safety chrome | Tampering / Spoofing | Repo sets `chrome_mode = "minimal"` or `profile = "full"` | `srx-kernel::parse_surface_config_layers` rejects all `surface.*`/`ui.*` repo keys (`INV-SURF-02`) and escalates `"Restricted · N blocked"`. |
| Pre-window `OrgMdm` bypass | Elevation of Privilege | Direct user TOML read ignores `OrgMdm` `flat` or `labeled` lock | Resolve `OrgMdm > UserGlobal > BuiltIn` before `cx.open_window(...)`. |
| Blocking IPC stalls Lane 0 `SafetyInput` | Availability / DoS | `poll_ui_pressure` blocks `DaemonWorker` | Use dedicated `UiPressureSubscriber` thread + `WorkerWakeupFn`. |
| Invisible Windows 11 `Close` hit-box | UX / FMEA | `opacity(0.0)` `HTCLOSE` closes window on blind click | Mount `Max` with `>= 3:1` ink; wake `Min`/`Close` at `0 ms` on caption-zone entry. |
| `60–540 Hz` clamp diagnostic flood | Availability / SRE | Every active frame writes `from == to`, evicting transition ring | Edge-trigger by `(requested, effective, reason, health_mask)` + `suppressed_duplicates` counter. |
| In-flow `StatusBar` expansion | Reliability / FMEA | Cursor brush resizes `TerminalDock` and fires `SIGWINCH` | Keep `StatusBar` fixed per mode; render transient reveals out-of-flow. |
| `16 GiB` UMA laptop latches `Blurred` | Resource / `P-13` | Compositor backing store competes with local LLM | Require `total_ram_bytes >= 24 GiB` in Tier-0 sync check for `Auto` `Blurred`. |

---

## Alternatives Considered

### Alternative A: Edit `vendor/gpui_platform_apple/src/process_info.rs` for AC Power

* **Pros:** Keeps power detection beside thermal probes in the vendored crate.
* **Cons:** `NSProcessInfo` exposes only `isLowPowerModeEnabled()`, forcing new `unsafe` IOKit FFI. `crates/srx-sys/src/hardware.rs` (`parse_macos_pmset_power`) already detects AC, Battery, and LowPower safely.
* **Reason for Rejection:** Rejected after `egm-codebase-details` and `egm-zoom-out` audits: invoke existing `refresh_host_probes()` off-thread instead.

### Alternative B: Vendor and Fork `gpui_platform_macos = "=0.3.0"` in Phase A

* **Pros:** Allows hiding native macOS `NSWindowButton` traffic lights in windowed mode.
* **Cons:** Adds a third vendored crate, `unsafe` AppKit audit surface, VoiceOver risk, and Sequoia Zoom-menu breakage.
* **Reason for Rejection:** The author deferred macOS windowed traffic-light hide to Checkpoint `0D` / Track B `Prangri`.

### Alternative C: Mount Windows 11 `WindowControlArea::Close` at `opacity(0.0)`

* **Pros:** Keeps zero pixels in the top-right corner at rest.
* **Cons:** Creates an invisible live `HTCLOSE` click trap and conflicts with `WCAG 2.2` SC `1.4.11`.
* **Reason for Rejection:** Rejected after `egm-inventive-catalyst` and `egm-design` audits: keep only `WindowControlArea::Max` mounted with `>= 3:1` ink and wake `Min`/`Close` at `0 ms` on caption-zone entry.

### Alternative D: Flip `CAMetalLayer.setOpaque()` Mid-Session

* **Pros:** Frees compositor alpha bandwidth when dropping to `F2 Flat`.
* **Cons:** Causes WindowServer surface flashes and drops `> 144 Hz` Direct-to-Display scanout.
* **Reason for Rejection:** The author rejected this path to uphold the creation-time latch in [ADR-0021](../adr/0021-morph.md).

### Alternative E: Ship Multi-Pass Dual Kawase Shaders in Phase A

* **Pros:** Enables per-panel `backdrop-filter: blur` inside GPUI modals.
* **Cons:** Phase-0 VRAM and Windows 11 DWM `Mica` latency remain unmeasured; pressures `<= 180 MiB` PSS and `P-13`.
* **Reason for Rejection:** The author deferred custom shaders to Phase B (`v0.2.0+`).

### Alternative F: Create `crates/srx-kit/src/chrome.rs` and `crates/srx-ui/src/gpui/motion.rs`

* **Pros:** Groups minimal-canvas types and custom spring equations into dedicated files.
* **Cons:** Duplicates `palette.rs` `ActionEntry`, `workbench.rs` `MenuItemEntry`, `shell.rs` `ToolBadgeCounts`, `OverlayDispatcher`, and GPUI `AnimationExt::with_animation`. Leaks CI oracle `RestingChromeMetrics` into `srx-mobile`/`srx-web`.
* **Reason for Rejection:** Rejected after `egm-zoom-out` audit: reuse existing `srx-kit::shell` and GPUI `AnimationExt::with_animation`.

### Alternative G: Wire `ModifierPreview` Hold Reveal and Modify `srx-web` / `srx-tui` Now

* **Pros:** Adds one more reveal trigger and updates three surfaces together.
* **Cons:** Modifier hold collides with Sticky Keys, `Option` dead keys, `Alt+A`, and `PTY Raw Lock`. Pure CSS `:hover` on `srx-web` `0 B` JS routes fails `WCAG 2.2` SC `1.4.13` `Esc` dismissal.
* **Reason for Rejection:** Rejected to reduce collision risk and keep Phase A focused on the stated desktop failures.

### Alternative H: Hide Non-Nominal Safety States or Enforce Unparameterized Global Word Caps

* **Pros:** Cuts resting words during elevated risk states and simplifies CI assertions.
* **Cons:** Violates `M-01`, `ICONOGRAPHY.md` §4, `P-14` counter-evidence, `200%` Dynamic Type, and i18n.
* **Reason for Rejection:** The author selected Nominal-Quiet / Anomaly-Loud with scoped nominal desktop gate bounds (`window_chrome_words <= 2`, `canvas_ratio_bps >= 9_300`).

---

## Non-Functional Requirements

* **Security and Privacy:** Enforce `OrgMdm > UserGlobal > BuiltIn` before `cx.open_window(...)` and deny all `surface.*` / `ui.*` repo keys (`INV-SURF-02`). Keep Zone 0 `SafetyCapsule` and Anomaly-Loud capsules opaque (`alpha = 1.0`), `Esc`-immune, and `500 ms` dwell-guarded (`VER-SURF-27`). Log enum-only diagnostics in `SrxCapRing`.
* **Performance and Latency:** Keep `srx-ui` `<= 180 MiB` PSS idle (`<= 320 MiB` active) and `0 B` offscreen shadow VRAM (Levien analytical SDF, `<= 4` shadowed sheets, `blur_radius <= 16 px`). Maintain `Dormant0Hz` after `<= 200 ms` `AnimationExt` transitions.
* **Accessibility and Contrast:** Meet `WCAG 2.2` SC `1.4.13`, `2.1.1`, `2.5.8`, and `1.4.11` (`>= 24x24 px` targets, `>= 3:1` control contrast). Keep `>= 4.5:1` linear-light text contrast (`>= 7.0:1` on `hc-*`). Enforce `ΔE_OK >= 0.12` in `cvd_safe`. Set `0 ms` duration under `reduced_motion`. Force opaque fills under `reduced_transparency`, `hc-*`, and `shunya-dark`. Prevent text clipping at `200%` Dynamic Type.
* **Compatibility and Rollback:** Keep `workbench-layout.v2.json` and `ui-state.v1.json` byte-compatible. Provide immediate rollback via `chrome_mode = "labeled"`, `--fidelity-profile flat`, or `SRX_RENDER_PROFILE=flat`.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Document |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Response-time thresholds support fast `150 ms` reveal and `< 100 ms` Frame 0. |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | Toolkit survey warns against bespoke animation/widget stacks; supports GPUI `AnimationExt` reuse. |
| [`10.1109/TVCG.2009.113`](https://doi.org/10.1109/TVCG.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD model enforces `ΔE_OK >= 0.12` on scrim-clamped themes. |
| [`10.1518/001872097778543886`](https://doi.org/10.1518/001872097778543886) | `threat` | [agents](../research/agents.md) | Automation complacency grounds Anomaly-Loud explicit text for non-nominal states. |
| [`2609.00006v1`](https://arxiv.org/abs/2609.00006v1) | `adopt` | [agents](../research/agents.md) | Harness engineering grounds minimal default chrome and progressive disclosure. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Provenance rules require visible notices on quota `Draining` / `429` rotation events. |

---

## Detailed Implementation Plan

Execute four cleanly scoped, independently compilable stages:

* **Stage 1 (Standalone Adaptive FX Bugfix — zero `chrome_mode`, zero new ADR):** Items 1, 2, 3, 4, 5, 6, 7, 8, and 9.
* **Stage 2 (Governance and `srx-kit` `ChromeMode` Seam):** Items 10, 11, 12, 13, 14, and 15.
* **Stage 3 (Minimal `chrome.rs`, Out-of-Flow Toast, Journey Sync, and Scoped Gates):** Items 16, 17, 18, 19, and 20.
* **Stage 4 (Cross-OS Window Controls):** Item 21 (Windows 11 `Max` + `0 ms` `Min`/`Close` wake and Linux `Decorations::Client` opt-out; macOS traffic lights stay native).

### Stage 1 — Adaptive FX Bugfix

> **Status (`fb4977a3e`):** Core Stage 1 fixes shipped on `origin/main`: `probe_health_mask`, `MorphClampDiagnostic`, `apply_manual_slider_step`, `SrxCapRing` `[morph_clamp]` diagnostics, `merge_host_probes_into_snapshot`, `Auto` -> `FidelityProfile::Layered` creation-time vibrancy latch, pre-window `UserSurfaceConfig` read in `gpui/window.rs::run_native_window_with_fonts`, and transparent `#sharbh-desktop-root` / opaque `#center-stage`. Optional Stage 1 polish remains open: `OrgMdm` pre-window lock, `24 GiB` UMA guard, `srx doctor --json` clamp export, and `persist_surface_patch`.

#### 1. `crates/srx-kit/src/morph.rs` (Modify)

* Add `apply_manual_slider_step` so explicit slider clicks step immediately within hardware and safety guards while keeping `STABILITY_STEP_UP_MS = 5_000 ms` inside `evaluate()` for all 20 `canonical_golden_vectors_yaml` cases.
* Define `MorphClampDiagnostic` with tuple key `(requested_profile, effective_profile, clamp_reason, probe_health_mask)` and `suppressed_duplicates: u32`.
* Add `total_ram_bytes >= 24 GiB` check for `BackdropMode::Auto` vibrancy eligibility.

#### 2. `crates/srx-kit/src/mcp_host.rs` (Modify)

* Add `update_morph_clamp_diagnostic` on `SrxCapRing` to replace the write-once `if self.morph_startup_verdict.is_none()` drop. Keep the 10-entry transition ring isolated from `from == to` clamps.

#### 3. `crates/srx-kit/src/density.rs` (Modify)

* Set static `MinimalShellState::new()` default to `FidelityProfile::Balanced` (zero runtime probes inside `const fn`). Add `MinimalShellState::with_fidelity(profile)`. Update `minimal_shell_state_and_appearance_event_round_trip`.

#### 4. `crates/srx-kernel/src/config.rs` (Modify)

* Update `SurfaceConfig::default().profile` and `DefaultConfigResolver::explain_defaults()` from `"flat"` to `"auto"`.
* Update `parse_surface_config_layers_enforces_density_lock_and_scrubs_invalid` assertions accordingly.

#### 5. `crates/srx-sys/src/hardware.rs` and `crates/srx-ui/src/backend.rs` (Modify)

* Reuse existing `parse_macos_pmset_power()` in `srx-sys`. Document explicit per-OS `RawHostProbes` coverage (`macOS`: Metal + `pmset`; `Windows`/`Linux`: safe OS probes failing unprobed GPU blur closed to `ProbeHealth::Unsupported`).
* Populate `gpu_kind`, `health.gpu`, `supports_verified_backdrop_blur`, and OS accessibility fields in `host_snapshot_from_sys` when live.

#### 6. `crates/srx-ui/src/daemon.rs` and `crates/srx-ui/src/shell.rs` (Modify)

* Add optional `WorkerWakeupFn` to `DesktopDaemonClient::spawn_ui_pressure_subscriber()` (`UiPressureSubscriber`). Add exponential reconnect backoff and local `srx-sys` fallback.
* Initialize `MorphSliderState::default()` (`auto: true`) in `DesktopShell::new`.
* Fix `DesktopShell::refresh_host_probes()` to merge `RawHostProbes` fields without overwriting GPUI display/GPU/thermal/accessibility fields.
* Remove the `now_ms == 0` guard in `set_morph_slider` and delegate to `apply_manual_slider_step`.

#### 7. `crates/srx-ui/src/gpui/tokens.rs` (Modify)

* Define `effect_mix_bps` × `blur_enabled` helpers: `F2 Flat` (`0 bps`, opaque `bg_canvas`), `F3 Balanced` (`5_000 bps`, opaque `bg_recessed`), and `F4 Layered` (`blur_enabled = true`, linear-light `zone2_scrim_alpha_min` without double-compositing under Zone 1 cushions). `F5 Optical` stays in Phase B (`v0.2.0+`).
* Define bounded Levien shadow parameters (`<= 4` concurrent sheets, `blur_radius <= 16 px`, off on `IdeFull` `>= 240 Hz`).

#### 8. `crates/srx-ui/src/gpui/window.rs`, `gpui/state/preferences.rs`, `gpui/daemon_bridge.rs`, `gpui_app.rs`, and `main.rs` (Modify)

* Resolve pre-window config through `srx-kernel::parse_surface_config_layers(org_mdm, user_global, repo)` before `cx.open_window(...)`.
* Change `backdrop_mode` in `run_native_window_with_morph_level` (`gpui/window.rs`) to `Option<BackdropMode>` to preserve `CLI > SRX_RENDER_PROFILE > config.toml > Auto` precedence with `main.rs`.
* Replace hardcoded `cfg!(target_os = "macos")` blur flag with Tier-0 synchronous probe result.
* Keep `MainStage` opaque (`alpha = 1.0`) and expose vibrancy on Zone 2 chrome strips only (shipped in `fb4977a3e`).
* Verify `restore_surface_preferences` (`gpui/state/preferences.rs`) loads `profile`, `level_pct`, and `backdrop_mode`. Add `persist_surface_patch` so `set_ui_density` does not overwrite unrelated surface fields.
* `gpui/daemon_bridge.rs` already polls `subscribe_ui_pressure` off-thread; confirm reconnect backoff and async `UiEffectsYieldAck` reporting.
* Fix `active_pacing_tier()` offline handling (`!connected`) and trigger `refresh_host_probes()` off-thread after Frame 0.

#### 9. `crates/srx/src/` and Stage 1 Tests (`gpui/tests.rs`, `tests/ui.rs`, `morph.rs`) (Modify)

* Emit `MorphClampDiagnostic` in `srx doctor --json`.
* Update `Flat`-boot assertions in `gpui/tests.rs` (`morph_popover_steps_levels_cycles_backdrop_and_restores_focus`, `native_window_background_latches_opaque_above_144hz_and_for_hc_or_kiosk`, `minimal_boot_defaults_f2_flat_and_collapsed_drawers`), `tests/ui.rs` (`desktop_shell_morph_policy_slider_pressure_and_status_chip`), and `morph.rs` (`auto_live_144hz_starts_balanced`). Add tests for `OrgMdm` pre-window lock, `refresh_host_probes()` merge safety, `UiPressureSubscriber` yield, and deduplicated `from == to` clamps.

### Stage 2 — Governance and Desktop `ChromePosture` Delta

#### 10. `crates/srx-kit/src/density.rs` and `crates/srx-kit/src/shell.rs` (Modify)

* Reuse `ChromePosture` (`Canvas`, `Quiet`, `Pinned`) from [design/minimal.md](./minimal.md) rather than adding a duplicate `ChromeMode` enum. Extend `Zone0PinReason` with any missing Rank 1 confinement, approval, capture, breaker, disconnect, quota-rotation, and `rejected_repo_keys_count` signals.

#### 11. `crates/srx-kernel/src/config.rs` (Modify)

* Align `chrome_posture` and tighten-only `org_mdm_locked_chrome_posture` inside `SurfaceConfig`. Add regression tests confirming `INV-SURF-02` rejects repo `surface.chrome_posture`.

#### 12. `adr/0051-chrome.md` (Accepted) and `adr/README.md` (Synced)

* Shipped `ADR-0051` amending `ADR-0001`, `ADR-0030`, and `P-14` (leaving `Proposed` `ADR-0021` untouched), with the six verified `T1` citations from `## Research Evidence Base`. Synced `adr/README.md` via `cargo xtask docs sync`.

#### 13. `principles/ergonomics.md`, `brand/ICONOGRAPHY.md`, and `specs/surfaces.md` (Modify)

* Amend `P-14` with Nominal-Quiet / Anomaly-Loud and replace stale `Lucide` text with `srx-icons`.
* Update `ICONOGRAPHY.md` §4 and `specs/surfaces.md` §4 `INV-SURF-13` (mandatory text on status/Rank 1 vs. pointer-GUI idle action icons).
* Reconcile `specs/surfaces.md` §3.3 (unified `[surface]` schema), §3.7 (`Cmd+Shift+P` vs. `Cmd+K` and `FocusRegionRing`), §6.6 (retired quota sidecar), and §6.12 (`MorphPopover` trigger via posture anchor glyph and `Cmd+Shift+P`).

#### 14. `design/workbench.md`, `design/morph.md`, and `design/README.md` (Modify)

* Reconcile `design/workbench.md` (top-edge arbitrator, `StatusBar` fixed `0 px`/`24 px`, Phase-A zero-fork vendor rule, and `0D` Win/Linux CSD boundary) and `design/morph.md` (`total_ram_bytes >= 24 GiB`, `MorphPopover` anchor, curtain semantics). Update `design/README.md`.

#### 15. `.srx/ste-glossary.toml` (Modify)

* Register Technical Names `MinimalCanvas`, `CanvasRatio`, `MorphClampDiagnostic`, and `floating-point`. (`ChromePosture` and `Zone0PinReason` already ship via [design/minimal.md](./minimal.md).)

### Stage 3 — Minimal `chrome.rs`, Out-of-Flow Toast, and Contract Sync

#### 16. `crates/srx-ui/src/gpui/chrome.rs` (Modify)

* Remove the `320 px` search box, duplicate `Thread`/`IDE` and `Terminal`/`Review`/`Files` pills, `"0 pending"`, and obsolete `status-zed-*` chips.
* Keep `StatusBar` fixed at `0 px` in `ThreadFirst` (`minimal`) and `24 px` in `IdeFull` or `labeled`.
* Mount two resting anchor glyphs (`sharbh-shield` and `search`, `28x28 px`) and a `min_w(px(80.0))` + `flex_shrink_0()` `WindowControlArea::Drag` spacer child.
* Render hover, `F6`-landmark, and Anomaly-Loud capsules out-of-flow with `"+N"` narrow overflow. Route `view.status_message` into `OverlayDispatcher` (`SafetyCapsule > UndoToast > TransientStatusToast`, `3 s` TTL, `Esc`-dismissible).
* Use GPUI `AnimationExt::with_animation` (`<= 200 ms`, `0 ms` on `reduced_motion`, `Flat`, `window_dormant`, or `PressureLevel::Critical`).

#### 17. `crates/srx-ui/src/gpui_app.rs`, `state.rs`, `lib.rs`, `thread.rs`, and `code.rs` (Modify)

* Add `!shift` to `Cmd+P` outside `TerminalLive`; bind `Cmd+Shift+P` on macOS inside `TerminalLive`.
* Add chrome landmark stop to `FocusRegionRing` (`F6` / `Shift+F6`) and unify top `8 px` edge hot-zone arbitrator.
* Remove legacy quota sidecar writes (`load_or_default_quota_panel_file`, `persist_quota_panel`) from `gpui_app.rs`, `chrome.rs`, and `state.rs`/`lib.rs`.
* Remove legacy `Mission Control` and `delta_bar` in `thread.rs`, drop obsolete `zed_agent` chip in `code.rs`, and project `code.rs` through `ChromeMode`.

#### 18. `journeys/screens/desktop.yaml` and `journeys/flows/*.yaml` (Modify)

* Update source journey YAML files so `cargo xtask journeys sync` regenerates `journeys/generated/contracts.json` cleanly (retaining Rank 1 resting anchors and adding reveal steps for secondary controls).

#### 19. `crates/srx-ui/tests/journeys_desktop.rs` and `crates/srx-ui/tests/chrome_gates.rs` (Modify / Create)

* Update the 11 desktop journey tests to reveal chrome before clicks on secondary controls.
* Host `1360x860` `VisualTestContext` gates inside `srx-ui/tests/` (since `srx-drive` has no `gpui-headless` feature): verify `window_chrome_words <= 2`, `pane_toolbar_words == 0`, `canvas_ratio_bps >= 9_300`, `200%` Dynamic Type zero-clip, `Dormant0Hz` post-settle stop, and `two-halves` liveness.

#### 20. `crates/srx-drive/src/gates.rs` (Modify)

* Add native Zone 0 invariance verification covering `SafetyCapsule` and Anomaly-Loud capsules on `sharbh-dark`, `sharbh-light`, `shunya-dark`, and `hc-dark`.

### Stage 4 — Cross-OS Window Controls

> **Status (`99ad915bf` + auto-hide follow-up):** Shipped on `origin/main` (`srx-sys::hardware` `WindowsChromeFallback`, `srx-kit::density` `resolve_window_controls`, `srx-ui` `WindowChromeState`, `render_macos_fullscreen_reveal_anchor`, and `render_platform_window_controls` wired into `chrome.rs` and `tabs.rs`). Auto-hide follow-up hides macOS traffic lights (`Window::set_native_titlebar_visibility`), Windows/Linux CSD buttons, and canvas anchors at rest in `ChromePosture::Canvas` with `<= 36 px` enter / `> 44 px` exit hover hysteresis.

#### 21. `crates/srx-ui/src/gpui/chrome.rs` (Modify — isolated Stage 4 slice)

* **Windows 11:** Mount `WindowControlArea::Max` with visible low-chroma ink (`>= 3:1`, `HTMAXBUTTON` preserved). Mount `Min` and `Close` with `0 ms` wake on caption-zone pointer entry. Wire `SM_CONVERTIBLESLATEMODE` and `SPI_GETHIGHCONTRAST` fallback checks.
* **Linux:** Inspect `window.window_decorations()` and render CSD caption widgets (`Min`, `Max`, `Close`) only under `Decorations::Client`. Omit buttons on tiling WMs.
* **macOS:** Keep native traffic lights in windowed mode; render clickable top-corner reveal anchor in fullscreen.

---

### Verification Plan

Run each command separately and confirm zero errors:

* **Format and Lint:**
  * `cargo fmt --all -- --check`
  * `cargo clippy --workspace --all-targets -- -D warnings`
* **Cross-Target Builds:**
  * `cargo check -p srx-kit --no-default-features --features std`
  * `cargo check -p srx-mobile`
  * `cargo build -p srx-web --target wasm32-unknown-unknown --release --no-default-features`
* **Unit, Web, and Integration Tests:**
  * `cargo test -p srx-kit -p srx-kernel -p srx-tui -p srx-web`
  * `cargo test -p srx-ui --features gpui-headless`
  * `cargo test -p srx-ui --features gpui-headless --test journeys_desktop`
  * `cargo xtask morph check`
  * `cargo xtask journeys sync && cargo xtask journeys check && cargo xtask journeys verify`
* **Visual Gate (requires native display/GPU session):**
  * `cargo test --release -p srx-drive --features gpui-native --test drive`
* **Docs, Research, and Track Walls:**
  * `cargo xtask docs sync && cargo xtask docs check`
  * `cargo xtask research check && cargo xtask research audit-citations`
  * `cargo xtask track check`
