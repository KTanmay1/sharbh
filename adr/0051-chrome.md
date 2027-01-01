# ADR-0051: Pointer-Desktop Icon-First Minimal Canvas and Anomaly-Loud Chrome

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** `2026-12-31`
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Amends:** [ADR-0001](./0001-ui.md), [ADR-0030](./0030-quota.md), and [P-14](../principles/ergonomics.md) (leaves Proposed [ADR-0021](./0021-morph.md) untouched)
* **References:** [ADR Index](./README.md) | [Minimal Canvas Design](../design/canvas.md) | [Pure-Canvas Contract](../design/minimal.md) | [Morph Design](../design/morph.md) | [Workbench Design](../design/workbench.md) | [P-14 Ergonomics](../principles/ergonomics.md) | [Iconography](../brand/ICONOGRAPHY.md) | [Surfaces Spec](../specs/surfaces.md)

---

## Context

Sharbh Desktop (`srx-ui`) accumulates persistent chrome text across the top bar, status bar, and pane headers. [design/minimal.md](../design/minimal.md) already shipped `ChromePosture` (`Canvas`, `Quiet`, `Pinned`), `EphemeralSurfaceMask`, `Zone0PinReason`, and `FocusRestoreStack` across all six surfaces.

Five `Zone0PinReason` bits left three `u8` bits unused and omitted policy-trust blocks, live capture or elevated autonomy, and quota or breaker degradation. `SurfaceConfig` in `crates/srx-kernel/src/config.rs` lacked `chrome_posture` and tighten-only `OrgMdm` locking. Governance docs still required text labels on every idle icon even on pointer desktops.

Because [ADR-0049](./0049-speculate.md) and [ADR-0050](./0050-checkers.md) occupy numbers `0049` and `0050`, this decision records number `0051`. It leaves Proposed [ADR-0021](./0021-morph.md) untouched so Phase-0 hardware measurements stay intact.

## Decision

1. **Extend `ChromePosture` and 8-bit `Zone0PinReason` (zero duplicate enums):** Reuse `ChromePosture` from [design/minimal.md](../design/minimal.md) rather than adding a parallel `ChromeMode` enum. Expand `Zone0PinReason` inside `crates/srx-kit/src/density.rs` to all 8 bits of `u8`:
   * `PolicyOrTrustBlocked` (`1 << 5`): `INV-SURF-02` rejected overrides, trust blocks, `open_gate_count`, or plugins safe mode.
   * `LiveCaptureOrAutonomy` (`1 << 6`): active mic or AV capture, elevated autonomy mode, or tainted context.
   * `QuotaOrBreakerDegraded` (`1 << 7`): open circuit breaker, BYO proxy injection, or quota `Draining` / `429` cooldown.
2. **Adopt Nominal-Quiet / Anomaly-Loud on pointer desktops:** In `ChromePosture::Canvas` under a nominal safe basin, keep `StatusBar` at `0 px` in `ThreadFirst` and show two anchor glyphs (`sharbh-shield` posture anchor and `search` palette anchor). Expand explicit opaque Zone 0 text-and-icon capsules whenever any `Zone0PinReason` bit fires. Render transient reveals out-of-flow with zero `SIGWINCH`.
3. **Partition mandatory icon text labels (`ICONOGRAPHY.md` §4 and `INV-SURF-13`):** Keep mandatory visible text labels on every status, Rank-1, and `Zone0PinReason` indicator. Permit idle pointer-desktop action glyphs without visible text under `ChromePosture::Canvas` when paired with a unique silhouette, an ASD-STE100 `AccessKit` name, and a hover/focus tooltip (`>= 24x24 px`, `>= 3:1` contrast). Always-visible labels remain available via `ChromePosture::Pinned`.
4. **Lock `surface.chrome_posture` via `INV-SURF-02` and tighten-only `OrgMdm`:** Add `chrome_posture` (default `"canvas"`), `org_mdm_locked_chrome_posture`, and scrubbed `invalid_user_chrome_posture_value` to `SurfaceConfig`. Reject all repository `surface.chrome_posture` keys (`INV-SURF-02`). Enforce monotonic `OrgMdm` rank (`canvas < quiet < pinned`) so organization policy can pin chrome visible but cannot hide labels a user pinned.
5. **Retire legacy quota sidecar writes and keep Phase A zero-fork:** Amend [ADR-0030](./0030-quota.md) to remove always-on ambient quota pills in `Canvas` mode and retire legacy quota sidecar writes in Stage 3 cleanup while escalating `Draining` / `429` / quarantined pool events via `QuotaOrBreakerDegraded`. Keep `vendor/gpui_platform_apple` and `gpui_platform_macos` untouched in Phase A (`v0.1.0`).

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Decision |
| :--- | :--- | :--- | :--- |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Response-time bounds anchor `150 ms` reveal and `< 100 ms` Frame 0. |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | Toolkit survey discourages bespoke animation stacks; reuse stock GPUI `AnimationExt`. |
| [`10.1109/TVCG.2009.113`](https://doi.org/10.1109/TVCG.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD model enforces `ΔE_OK >= 0.12` on scrim-clamped themes. |
| [`10.1518/001872097778543886`](https://doi.org/10.1518/001872097778543886) | `threat` | [agents](../research/agents.md) | Automation complacency grounds Anomaly-Loud explicit text for non-nominal states. |
| [`2609.00006v1`](https://arxiv.org/abs/2609.00006v1) | `adopt` | [agents](../research/agents.md) | Harness engineering grounds minimal default chrome and progressive disclosure. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Provenance rules require visible notices on quota `Draining` / `429` rotation events. |

## Consequences

* **Positive:** Reuses `ChromePosture` and `pin_reasons: u8` with `0` new crates, `0` new wire opcodes, `0` SQLite migrations, and full `INV-SURF-02` / `OrgMdm` protection. All Rank-1 escalations pierce `Canvas` unconditionally.
* **Trade-off:** Pointer-desktop users learn secondary shortcuts via `Cmd+Shift+P`, `FocusRegionRing` (`F6`), or hover unless they select `ChromePosture::Pinned`.
* **Deferred:** MacOS windowed traffic-light auto-hide, Windows caption controls, and Linux `Decorations::Client` auto-hide ship via stock GPUI `0.3.0` (`Window::set_native_titlebar_visibility`, `Window::window_decorations`, and `WindowControlArea`) with zero vendor forks.

## Alternatives Considered

* **Add a parallel `ChromeMode` enum in `srx-kit::shell`:** Rejected; duplicates `ChromePosture` already shipped by [design/minimal.md](../design/minimal.md).
* **Cross-amend Proposed `ADR-0021`:** Rejected; keeps Phase-0 hardware measurement gates separate from desktop chrome governance.
* **Hide non-nominal safety signals at rest:** Rejected; violates `M-01`, `P-02`, `P-03`, and automation-complacency evidence.
