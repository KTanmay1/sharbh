# Modular Application Engine Architecture Consolidated Review Report

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Resolved in [apps.md](./apps.md) (All `11` Blockers, `9` Majors, and `5` Nits applied; `5` author decisions locked)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Modular Apps Design](./apps.md) | [Master Architecture](./architecture.md) | [Release Roadmap](./roadmap.md) | [Desktop Workbench](./workbench.md) | [Rewrite Design](./rewrite.md) | [Rewrite Review Precedent](./audit.md) | [Core Principles](../principles/README.md) | [ADR Index](../adr/README.md)

---

## Review Verdict and Scope

* **Target Document:** [design/apps.md](./apps.md) (`473` lines total).
* **Semantic Split:** `FeatureRange` covers lines `1..395`. `DetailedRange` covers lines `396..473`.
* **Verdict:** **Request Changes** — `11` Blockers, `9` Majors, and `5` Nits after deduplication across 8 independent Goldfish agents.
* **Key Takeaway:** The `+0` workspace crate `v0.1.0` freeze and deferred post-`M3` FFI boundary survive scrutiny. The draft fails readiness on `alacritty_terminal` `wasm32` builds and `default = [Layer1]` vs. `cargo publish` rules. It also fails on root `default-features = false` breakage, live symbol collisions, and `K-INV-12` redactor drift. Further defects include `AirgapLocal` and `TrustedChromeVault` security conflicts, `chat_dag` duplication against [workbench.md](./workbench.md), and `DirectSurfaceSlot` SHM UB. Finally, `wall.rs` causes CI regressions, and `Tantrh` conflicts with `SharbhDev` in [rewrite.md](./rewrite.md).

### Reviewer Status

| Stage | Reviewer | Scope | Status |
| :--- | :--- | :--- | :--- |
| Stage 5 | `egm-zoom-out` | Full file (`1..473`) | completed |
| Stage 5 | `egm-inventive-catalyst` | Full file (`1..473`) | completed |
| Stage 6 | `egm-comprehension` | Full file alone (no context, no standard) | completed |
| Stage 7 | `egm-design` | `FeatureRange` (`1..395`) | completed |
| Stage 7 | `egm-structural` | `FeatureRange` (`1..395`) | completed |
| Stage 7 | `egm-style` | `FeatureRange` (`1..395`) | completed |
| Stage 9 | `egm-implementation-readiness` | `DetailedRange` (`396..473`) | completed |
| Stage 9 | `egm-codebase-details` | `DetailedRange` (`396..473`) and live code | completed |
| Stage 9 | `egm-style` | `DetailedRange` (`396..473`) | completed |

---

## Stage 6 Comprehension Paraphrase (Document Alone)

The `egm-comprehension` reviewer read [design/apps.md](./apps.md) with zero external context and produced these two summaries verbatim.

### Paraphrase of Feature Specification (Lines 1–395)

**How the existing system works, per this document:** Sharbh is a `44`-crate ADE workspace embedding `14` application domains across six user-facing surfaces (`CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile`/`Tablet`, and `TV`), coordinated by a resident daemon (`srxd`) that owns single-writer SQLite state (`srx-store` / `srx-kernel.db`), `Cedar` policy (`srx-policy`), and binary `postcard` IPC (`srx-proto`). Today, candidate crates are coupled to `srx-policy` and `srx-proto`, terminal VT emulation (`alacritty_terminal 0.26`) is duplicated across `srx-pty` and `srx-ui`, chat state is fragmented across five crates with batch-only Markdown, `srx-webview` is an in-memory mock pulling `srx-kit` (`std`, `editor`) with metadata-only PDF previews, and `srx-mobile`'s FFI uses one global mutex, unversioned positional `postcard`, unbounded `control_events`, and `-4` error collapsing.

**What this proposes:** Introduce a three-layer engine architecture in place inside the existing `44`-crate workspace (`+0` crates through `v0.1.0` GA / `M2`). Layer 0 isolates four Core Engine seams (`srx-editor`, `srx-pty::vt_core`, `srx-webview::browser_core`, and `srx-kit::chat_dag`) under `--no-default-features` as `#![forbid(unsafe_code)]`, `wasm32`-clean state machines with zero `srx-*` dependencies, unconditional input hygiene, and fail-closed hook traits (`PolicyGate`, `SecretRedactor`, `EgressGuard`, `MonotonicClock`, `EngineTelemetrySink`). Layer 1 preserves isolated OS peers and drivers (`srxd`, `srx-pty::mux`, out-of-process `srx-webview::worker`, plus Wave 2 internal seams in `srx-vcs`, `srx-debug`, and `srx-index`), retiring `srx-ui::terminal`'s duplicate VT and unifying chat projections around `chat_dag` without displacing `srx-store` as sole SQLite writer. Layer 2 delivers thin surfaces and multicall standalone focus modes (`srx` and `srx-ui --app <terminal|editor|chat|browser>`) over `kit-core` and `StranglerSeam` (`DirectSurfaceSlot`) with explicit posture badges, enforced by a pure-Rust `cargo xtask wall check`. Dual-lane `*-ffi` leaves (namespaced 8-symbol versioned `postcard` control plane, flat `#[repr(C)]` hot viewport plane, separate `wasm32` ABI) and a 7-point `crates.io` graduation to standalone `Tantrh` repositories are deferred until after `M2`, `M3`, and `OQ-S3` trademark resolution; all 14 domains are triaged so Wave 2 and host-ADE domains stay internal.

### Paraphrase of Detailed Implementation Plan (Lines 396–473)

The implementation plan stages work across four waves while keeping root `Cargo.toml` at `44` members through `v0.1.0` GA (`M2`) and preserving `srx-proto` opcodes, SQLite DDL, and desktop packaging manifests for clean `git revert` rollback. **Wave 0** normalizes legacy `SharbhDev` references to `Tantrh`, reconciles drifted ADR/dossier/spec ledgers, gates `serde/std` in `srx-kit`, and later creates `adr/0032-apps.md` post-review. **Wave 1** (post-Checkpoint `0D`) implements `cargo xtask wall check`, replaces CI's hardcoded bash wall loop, and extracts the four Layer 0 seams in place (`srx-editor` local offsets + `ade` bridge; `srx-pty::vt_core` retiring `srx-ui`'s duplicate VT; `srx-webview::browser_core` removing `srx-kit`; and `srx-kit::chat_dag` + `kit-core`/`kit-ade` split unifying client projections). **Wave 2** adds `DirectSurfaceSlot` and `--app <terminal|editor|chat|browser>` standalone focus modes with posture badges to `srx-ui` and `srx`, plus internal isolation and `MonotonicClock` injection across `srx-vcs`, `srx-debug`, `srx-index`, `srx-agent`, and `srx-ui::zed_ai`. **Wave 3** (deferred post-`M2`/`M3`/`OQ-S3`) adds `srx-xtask` FFI boundary, SemVer, and C header checks, creates dual-lane `*-ffi` leaves (starting with `srx-editor-ffi`), and runs the 7-point `Tantrh/<repo>` `crates.io` graduation cutovers; verification runs purity/Wasm builds, `nextest`/`fmt`/`clippy`, `cargo deny`, `xtask` walls, E2E rollback checks, and post-`M3` ABI/sanitizer/fuzz suites.

---

## Consolidated Action Items by Priority

### Blockers (`B-01` through `B-11`)

* **`B-01` — `alacritty_terminal 0.26` cannot compile on `wasm32-unknown-unknown`:** `Cargo.lock:138-176` shows that `alacritty_terminal` pulls OS-only crates unconditionally (`polling`, `signal-hook`, `rustix-openpty`, `miow`, `parking_lot`, `home`, `libc`, `windows-sys`). It provides zero `no-tty` feature. Gate `alacritty_terminal` behind `cfg(not(target_arch = "wasm32"))`. Use a pure `vte 0.15` cell grid on `wasm32`, or limit `AlacrittyVtBackend` to native targets.
* **`B-02` — `srx-pty` and `srx-webview` `[[bin]]` targets lack `required-features`, and `wasm32` check omits `--lib`:** Both `src/main.rs` files import `srx_proto`, `srx_pty_sys`, or `srx_sandbox` unconditionally. Add `required-features = ["mux"]` on `srx-pty` `[[bin]]`. Add `required-features = ["worker"]` on `srx-webview` `[[bin]]`. Pass `--lib` to `cargo check --target wasm32-unknown-unknown --no-default-features`.
* **`B-03` — `default = [Layer1]` breaks `cargo publish` and root `default-features = false`, and `srx-kit` feature layout conflicts:** Cargo rejects `cargo publish` if any dependency in `Cargo.toml` (even `optional = true`) points to an unpublished workspace `path` crate. State that post-`M3` graduation extracts the Layer 0 library crate cleanly, or invert Layer 1 bridges into ADE consumers. Root `Cargo.toml:98, 104` sets `default-features = false` on `srx-editor` and `srx-kit`. All workspace callers (`srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`, `srx`, `srx-drive`, `srx-design`) and `.github/workflows/ci.yml:68-70` break unless updated. `srx-editor/src/diff.rs:8, 560, 564` also imports `srx_proto::{Oid, TrustRank}` beyond the 5 offsets. `srx-kit` `kit-core` modules (`breakpoints.rs`, `density.rs`, `morph.rs`, `i18n.rs`, `fonts.rs`, `types.rs`) import `srx-proto`, `srx-icons`, and `std::fs`. Native `srx-kit/Cargo.toml:28-32` links `srx-policy` unconditionally. Fix the conflict between additive `kit-core` (L418) and `--no-default-features` compiling `chat_dag` (L58, L165, L434). Reconcile `srx-kit` tier placement between §1 (Layer 0/1) and §6 (`Layer2Surface`).
* **`B-04` — Hidden `srx-*` edges in `srx-webview` and `TrustedChromeVault` custody violation:** `crates/srx-webview/src/plugin_frame.rs:5-6` imports `srx_kit::MAX_WIDGET_FRAME_BYTES` and `srx_proto::TrustRank`. `pdf.rs:5` imports `srx_policy::LinearSecretMatcher`, and `vault.rs:6` imports `srx_sandbox::LoopbackPreviewProxy`. `profile.rs` and `preview.rs` import `srx_proto::EgressTier`, `srx_sandbox::*`, and `std::fs`. `WebviewHost` returns `Result<_, SurfaceError>`. Placing `TrustedChromeVault` inside `srx-webview::worker` exposes credentials inside the untrusted WebView/CDP worker process. That violates `vault.rs` and `design/workbench.md:149`. Moving `vault.rs` out strips `DEFAULT_VAULT_BLOCKED_DOMAINS` from Layer 0. Keep `DEFAULT_VAULT_BLOCKED_DOMAINS` and `is_vault_domain_blocked` in Layer 0 `browser_core`. Keep `TrustedChromeVault` out of `srx-webview::worker`.
* **`B-05` — Duplicated 5 `hooks.rs` traits collide with live symbols, break `no_std`, and multiply `K-INV-12` redactor drift:** `EffectIntent` already exists in `crates/srx-kit/src/morph.rs` (re-exported as `srx_kit::EffectIntent`). `MonotonicClock` exists in `crates/srx-editor/src/macros.rs:21` as `fn elapsed_ms(&self) -> u64` (no `now_ns`, no `Send + Sync`). `UiTelemetrySink` exists in `crates/srx-kit/src/mcp_host.rs`. `crates/srx-kit/src/secret_compat.rs` already drifted from `srx-policy::LinearSecretMatcher`. It omits `SRX-RK1-`, `Bearer `, BiDi-stripped rescan, and Aho-Corasick. Four copies multiply CVE drift. Replace `std::net::IpAddr` with `core::net::IpAddr`. Remove unused hooks from pure crates (`srx-editor` and `vt_core` need no `EgressGuard`). Rename colliding types. Single-source hygiene rules through `srx-xtask` sync or sans-I/O effect values.
* **`B-06` — `AirgapLocal` vs. `AirgapDenyGuard` and `--allow-loopback` contradiction plus incomplete SSRF blocklist:** Glossary (L26) defines `AirgapLocal` as permitting local loopback only. Section 2 (L203) defines `AirgapDenyGuard` as blocking `127.0.0.0/8`. It omits `::1/128`, `0.0.0.0/8`, RFC 1918 ranges, `100.64.0.0/10`, NAT64/6to4/Teredo, `*.localhost`, and `metadata.google.internal`. That allows public internet and `ip: None` DNS rebinding by default. Blanket `--allow-loopback` exposes local `srx-proxy`, `srx-llm`, and Ollama ports. Reconcile `AirgapLocal` semantics. Require full `srx-sandbox/src/ssrf.rs` parity with fail-closed `ip: None`. Replace `--allow-loopback` with port-pinned and origin-pinned `--allow-loopback-origin`.
* **`B-07` — `chat_dag` duplicates [workbench.md](./workbench.md) Markdown engine, erases `TrustRank` taint, and lacks replay/DoS bounds:** [workbench.md](./workbench.md) already specifies `pulldown-cmark` sealed-and-tail streaming Markdown in `crates/srx-ui/src/gpui/markdown.rs`. `srx-editor/src/markdown.rs` and [outliner.md](./outliner.md) also exist. Storing `meta: M` only on `TurnStart` (and passing `M = ()` across FFI) erases per-tool `TrustRank` taint on `UntrustedExternal` outputs. Missing `seq: u64` and `SnapshotReplace` breaks the `srxd` 256-event replay ring. An unbounded mutable Markdown tail creates an `O(N^2)` DoS vector. Converge on one streaming Markdown IR. Attach `TrustRank` per node and tool block. Add `seq: u64` and `SnapshotReplace`. Cap mutable tail bytes.
* **`B-08` — `DirectSurfaceSlot` raw `PROT_READ` SHM concurrency UB and `SurfaceBackend` GPUI mismatch:** Raw `PROT_READ` shared-memory reads during concurrent writer updates cause Rust UB. They also create macOS `SIGBUS` truncation hazards without atomic or volatile copy-out in a `-sys` leaf. Furthermore, `SurfaceBackend` in `crates/srx-ui/src/backend.rs` is a software smoke raster trait rather than the live GPUI `0.3.0` view tree. Specify safe double-buffered SHM copy semantics and the actual GPUI `0.3.0` integration path.
* **`B-09` — Wave 1 `wall.rs` drops ~35 CI walls and duplicates `gui.rs::run_wall`:** Replacing `.github/workflows/ci.yml:146-326` with the 3-tier table in §6 drops roughly 35 per-crate `K-INV-15` walls. It also drops `.from_env(` bans and ambient credential scans. It duplicates `crates/srx-xtask/src/gui.rs::run_wall`. Extend or unify `gui.rs::run_wall`. Verify parity with every existing `ci.yml` wall before deleting bash checks.
* **`B-10` — Wave 0 org rename contradicts [rewrite.md](./rewrite.md) and misses live references:** Wave 0 renames `SharbhDev` to `Tantrh`. By contrast, [rewrite.md](./rewrite.md) renames `Tantrh` to `SharbhDev`. Wave 0 also omits `.github/workflows/ci.yml:923`, `.agents/rules/sharbh.md`, `crates/srx-xtask/src/validate.rs` test fixtures, and the `.gitmodules` SSH-to-HTTPS fix for `mandrh`. Reconcile canonical org direction with [rewrite.md](./rewrite.md) and list every target file.
* **`B-11` — Internal document contradictions, invalid Mermaid edges, and undefined normative gates:** Fix the `44`-crate vs. `38`-crate freeze conflict (L302 vs. 7 other lines). Resolve `OQ-APP-2` marked open on L81 but decided on L259. Fix duplicate step number `5.` on L408 and L412. Fix Mermaid L155–157 self-edges (`L2 --> SHELL/OTH/FFI`) and inverted downward dependency arrows (L126–158). Define `M0`, `M1`, `M4`, `G14`, `K-INV-12`, `K-INV-15`, `Track A`, `Track B`, and `TrustedChromeVault` inline or in the Glossary.

### Majors (`M-01` through `M-09`)

* **`M-01` — `srx-pty::vt_core` API gap and `360 Hz` performance mismatch:** `crates/srx-pty/src/vt.rs:124` returns empty `dirty_rows` and `Vec<String>` lines. It lacks styled cells, scrollback, `alt_screen`, and selection APIs needed by `srx-ui::terminal.rs`. Root `Cargo.toml` omits `srx-pty` in `[workspace.dependencies]`. `DropPasteGuard` exists only in `crates/srx-ui/src/security.rs`. `PackedViewportFrameV1` type ownership vs. `specs/pty.md` remains unresolved.
* **`M-02` — Post-`M3` `postcard` C-ABI codec flaw and missing external-demand graduation gate:** Public `postcard` over C-ABI retains the no-native-Swift/C-codec weakness from Problem #3. Evaluate `#[repr(C)]` size-prefixed commands or JSON with a single-schema emitter in `srx-xtask` plus a double-buffered hot POD snapshot. Add an eighth graduation gate that verifies active external consumer demand before repository split.
* **`M-03` — Premature `OQ-APP-1` offset duplication in `srx-editor`:** `crates/srx-ui/src/{zed_ai.rs,workspace.rs}` mixes `srx_proto` offset types directly with `srx-editor` APIs. Defer local offset duplication until post-`M3` publish preparation, or list every consumer adapter update explicitly.
* **`M-04` — Missing Wave 1–3 implementation file targets:** Wave 1 Task 11 omits surface consumer files (`srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`). Wave 2 Tasks 12–14 omit `srx-ui/Cargo.toml`, `gpui_app.rs`, `srx-debug/src/disasm.rs`, and `srx-vcs/src/types.rs`. They also omit extra `SystemTime::now()` sites and the concrete edit to `crates/srx-index/Cargo.toml`. Wave 3 omits `crates/srx-xtask/src/release.rs::USABLE_ADE_CORE_CRATES` and `srx-docgen`'s `ROADMAP_PARTITION_DRIFT` rule.
* **`M-05` — Underspecified standalone focus modes (`--app chat` and `--app browser`):** State whether `srx --app <mode>` invokes `srx-ui` or falls back to TUI. Define what `--app chat` does without SQLite, LLM, or policy custody in `srxd`. Define how `--app browser` spawns `srx-webview::worker` outside `srxd`. Otherwise, trim `--app chat` and `--app browser` from Wave 2.
* **`M-06` — Undefined Archetypes, unexplained `srx-design`, ungrounded `9` binaries count, and incomplete §6 wall spec:** Define Archetypes `A`, `B`, `C`, and `Host *` before the Triage Matrix. Explain or remove `srx-design` on L300. Derive the `9` separate signed desktop installer binaries count. List `Layer0Pure` crates. Define `srx-sn`, `pn-sbc`, `srx-drive`, `FORBIDDEN_SURFACE_CRATES`, `FORBIDDEN_GPUI_NATIVE_CRATES`, `check_kit_clock_hygiene`, `UNSAFE_DENY_ALLOWLIST`, and `check_srx_web_unsafe_boundary`.
* **`M-07` — Undefined acronyms, domain concepts, and unlinked ADRs:** Expand `ADE`. Explain `OQ-S3` Juniper Networks trademark impact on `libsrx_*`. Define `HolisticCheckpoint`, `ReconnectSecret`, `DropPasteGuard`, `StreamLayoutBudget`, `CAS`-spill, `PackedViewportFrameV1`, `.srxcap`, and `SwarmTraceExt`. Also define `TrustRank`, `ApprovalReceipt`, `V01_DESKTOP_BINS`, `VER-SURF-55`, `ZERO_ENTITLEMENT_SUBMODULES`, `mandrh`, `catalog`, `OQ-L2`, and `quota-panel.v1.json`. Link and briefly summarize `ADR-0001`, `0003`, `0004`, `0005`, `0009`, `0019`, `0020`, `0029`, and `0031`.
* **`M-08` — Verification Plan mismatches:** Replace `cargo nextest` with CI's `cargo test`. Add `cargo xtask gui tier0`, `cargo xtask flow agents check`, and `rustup target add wasm32-unknown-unknown`. Provide executable commands for `journeys` and `live-daemon-e2e`. Clarify `cargo xtask gui wall` vs. `cargo xtask wall check`.
* **`M-09` — ASD-STE100 Issue 9 prose violations in [apps.md](./apps.md):** Shorten `12` procedural sentences over `20` words and `11` descriptive sentences over `25` words. Replace roughly `20` disallowed `-ing` verb forms outside Technical Names. Rewrite passive voice in Alternatives A–H. Standardize `MonotonicClock` and `SemVer`.

### Nits (`N-01` through `N-05`)

* **`N-01` — Hook naming and CUJ 1 completeness:** Replace `Clock` with `MonotonicClock` on L58 and L91. Add `EgressGuard` and `EngineTelemetrySink` to CUJ 1.
* **`N-02` — Double-compilation explanation:** Explain why `srx-policy` compiles `cedar-policy = "4"` twice (L47).
* **`N-03` — Local identifiers and forward references:** Gloss `self.oc`, `srx-ui::zed_ai`, `SanState`, `PluginUiFrameSpec`, `srx-wit`, `DbIntrospect`, `ui://`, `srx-flagship`, and Outliner's two grammars. Fix forward references (`Core 4`, `Checkpoints 0E–0J`, overloaded `Wave 2`).
* **`N-04` — External tool glosses:** Add brief inline glosses and dossier links for `libghostty-vt` and `Rex` on first prose mention.
* **`N-05` — Process jargon and footer cleanup:** Remove internal review jargon (`/egm-review`, `Step 3`, `Goldfish`, `TRIZ`, `IFR`, `O-1–O-3`) from reader-facing sections. Delete the `*Drafted with EGM*` footer.

---

## Traceability Matrix

| ID | Priority | Stage(s) | Source Goldfish Reviewer(s) |
| :--- | :--- | :--- | :--- |
| `B-01` | Blocker | 9 | `egm-implementation-readiness`, `egm-codebase-details` |
| `B-02` | Blocker | 9 | `egm-implementation-readiness`, `egm-codebase-details` |
| `B-03` | Blocker | 5, 6, 7, 9 | `egm-inventive-catalyst`, `egm-comprehension`, `egm-design`, `egm-structural`, `egm-implementation-readiness`, `egm-codebase-details` |
| `B-04` | Blocker | 7, 9 | `egm-design`, `egm-implementation-readiness`, `egm-codebase-details` |
| `B-05` | Blocker | 5, 7, 9 | `egm-zoom-out`, `egm-inventive-catalyst`, `egm-design`, `egm-codebase-details` |
| `B-06` | Blocker | 6, 7 | `egm-comprehension`, `egm-design` |
| `B-07` | Blocker | 5, 7 | `egm-zoom-out`, `egm-inventive-catalyst`, `egm-design` |
| `B-08` | Blocker | 5, 7 | `egm-zoom-out`, `egm-inventive-catalyst`, `egm-design` |
| `B-09` | Blocker | 5, 9 | `egm-zoom-out`, `egm-implementation-readiness`, `egm-codebase-details` |
| `B-10` | Blocker | 5, 9 | `egm-zoom-out`, `egm-implementation-readiness`, `egm-codebase-details` |
| `B-11` | Blocker | 6, 7, 9 | `egm-comprehension`, `egm-design`, `egm-structural`, `egm-style`, `egm-implementation-readiness`, `egm-codebase-details` |
| `M-01` | Major | 5, 7, 9 | `egm-inventive-catalyst`, `egm-design`, `egm-implementation-readiness`, `egm-codebase-details` |
| `M-02` | Major | 5, 7 | `egm-zoom-out`, `egm-inventive-catalyst`, `egm-design` |
| `M-03` | Major | 5, 9 | `egm-zoom-out`, `egm-codebase-details` |
| `M-04` | Major | 9 | `egm-implementation-readiness`, `egm-codebase-details` |
| `M-05` | Major | 6 | `egm-comprehension` |
| `M-06` | Major | 6 | `egm-comprehension` |
| `M-07` | Major | 6 | `egm-comprehension` |
| `M-08` | Major | 9 | `egm-implementation-readiness` |
| `M-09` | Major | 7, 9 | `egm-style` |
| `N-01` | Nit | 6 | `egm-comprehension` |
| `N-02` | Nit | 6 | `egm-comprehension` |
| `N-03` | Nit | 6 | `egm-comprehension` |
| `N-04` | Nit | 6 | `egm-comprehension` |
| `N-05` | Nit | 6, 7, 9 | `egm-comprehension`, `egm-style` |

---

## Resolution Summary

All `25` findings (`B-01`–`B-11`, `M-01`–`M-09`, `N-01`–`N-05`) are resolved in [apps.md](./apps.md) under five locked author decisions:

1. **Canonical org name (`A1` / `B-10`):** Use `Tantrh` (`https://github.com/Tantrh`) across Sharbh and include [rewrite.md](./rewrite.md) in Wave 0 normalization.
2. **Full Wave 1 and Wave 2 scope (`A2` / `M-03`, `M-05`):** Include `OQ-APP-1` local offsets and `diff.rs` decoupling in Wave 1 and specify all four `--app` modes (`terminal`, `editor`, `chat`, `browser`) in Wave 2.
3. **`srx-pty::vt_core` `wasm32` strategy (`A3` / `B-01`):** Gate `alacritty_terminal` to `cfg(not(target_arch = "wasm32"))` and use a pure `vte 0.15` cell grid on `wasm32`.
4. **`chat_dag` Markdown convergence (`A4` / `B-07`):** Converge `chat_dag` onto [workbench.md](./workbench.md) `pulldown-cmark` sealed-and-tail IR with per-node `TrustLevel`, `seq: u64`, `SnapshotReplace`, and a `64 KiB` tail cap.
5. **Feature polarity and `K-INV-12` hygiene sync (`A5` / `B-03`, `B-05`):** Keep `default = [Layer1]` in-workspace (extract Layer 0 crate before post-`M3` `cargo publish`), update root `default-features = false` callers, and synchronize `K-INV-12` secret redactors through `srx-xtask`.

`apps.md` also adds the `Proposed Standalone Application Naming Catalog` covering all `14` applications with secular Sanskrit craft roots, `lib<name>_*` ABI prefixes, and plain English alternates.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Report |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | *Cedar* grounds fail-closed Layer 1 authorization and `AirgapLocal` boundaries (`B-06`). |
| [`2412.06090v1`](https://arxiv.org/abs/2412.06090v1) | `threat` | [terminal](../research/terminal.md) | Terminal escape threats ground unconditional sanitization in `srx-pty::vt_core` (`B-01`, `M-01`). |
| [`2512.01295`](https://arxiv.org/abs/2512.01295) | `adopt` | [security](../research/security.md) | Systems security walls ground keeping `TrustedChromeVault` outside `srx-webview::worker` (`B-04`). |
