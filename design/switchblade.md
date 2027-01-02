# Sharbh Deep-Link Ingress and Fast Palette Summon

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-29
* **Version:** `0.0.1`
* **Status:** Implemented (Waves 1–2 Complete; Live GPUI Push Subscriber Wired)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Workbench RFC](./workbench.md) | [Plugin Ecosystem](./plugins.md) | [Testing Architecture](./testing.md) | [Settings](./settings.md) | [Identity](./identity.md) | [Roadmap](./roadmap.md) | [Protocol Spec](../specs/proto.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0025](../adr/0025-identity.md) | [Consolidated Review](./reviews/switchblade/consolidated_review_report.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| **Switchblade** | External `MIT` desktop launcher from [Anomaly](https://anoma.ly/switchblade/) that motivated this design. |
| **Link Action Mode** | Policy class (`Open`, `Stage`, `Confirm`, `Deny`) that `srxd` assigns to each external URI. |
| **Safety Capsule** | Zone 0 approval prompt tied to a server digest with a `500 ms` lock before activation. |
| **Zone 0** | Top optical layer that stays opaque and ignores drawers or blur. |
| **AirgapLocal** | Default network tier that permits only local loopback traffic. |
| **Command Palette** | In-window `srx-ui` search bar for workspace commands and navigation. |
| **Track A** | Frozen `44`-crate pure-Rust Sharbh workspace in `sharbh` per [roadmap.md](./roadmap.md). |
| **Track B** | Excluded `Prangri` and `Shulni` submodules with zero dependency from Track A. |

## Overview

This design keeps the `v0.1.0` lessons from [Anomaly Switchblade](https://github.com/anomalyco/switchblade) inside one focused Track A boundary. It pairs fail-closed external deep-link ingress evaluated in `srxd` with a fast IPC summon command (`srx palette`).

All work stays inside the frozen `44` active Track A crates per [AGENTS.md](../AGENTS.md). It adds zero `unsafe` hotkey FFI, zero Track B dependency, and zero collisions with [workbench.md](./workbench.md).

## Scope Cut and Follow-Up Splits

The Stage 8 review in [consolidated_review_report.md](./reviews/switchblade/consolidated_review_report.md) rejected an eight-workstream draft and split its scope as follows:

| Disposition | Items | Target Location |
| :--- | :--- | :--- |
| **Drop** | Duplicate `srx ask` (`Chat` alias), `DropPasteGuard`, `BackendDriver`, and provider headers; C `-Werror` on pure-Rust `srx-pqc-sys` and `srx-mobile`; `[ext.commands]` runner; three-OS hotkey FFI; parallel dotfiles CAS; orphan `srx-site` `/llms.txt`. | Delete from this design. [workbench.md](./workbench.md) owns `DropPasteGuard`, `BackendDriver`, and provider headers. |
| **Fold** | Shared `plugin_id` validator in `srx-proto` and `WasmHostDispatcher` lock fix; `sync_scope` column (`LocalOnly`, `VaultId::AppearanceWallboard`, `VaultId::Workspace`); `proptest` state tests in `srx-kit`; `tools/srx-xtask/src/pqc.rs` C flags; excluded-crate count sync (`17`). | Move into [plugins.md](./plugins.md), [settings.md](./settings.md), [testing.md](./testing.md), and one `cargo xtask docs sync` pull request. |
| **Split** | `v0.2.0+` release code signatures and updater rollback; post-`G0`/`G2`/`G14` desktop launcher addendum; six-framework tool dossier. | Implemented [updater.md](./updater.md) ([ADR-0043](../adr/0043-updater.md)) and [dossiers/switchblade/README.md](../dossiers/switchblade/README.md); drafted `Proposed` addenda at [Tantrh/prangri ADR-0019](https://github.com/Tantrh/prangri/blob/main/adr/0019-desktop-launcher.md) and [Tantrh/shulni ADR-0015](https://github.com/Tantrh/shulni/blob/main/adr/0015-desktop-launcher-seam.md). |

## The Problem

Three gaps block safe external triggers into Sharbh today:

1. **Client-only deep-link checks with closed verbs:** `DeepLinkGuard` runs only inside `srx-ui` over five hardcoded verbs. It lacks daemon verification, a `Cedar` policy action, a `Stage` prefill mode, and protection against modal floods.
2. **No flag-safe cold-start OS handoff:** OS protocol handlers lack a single-argument CLI bridge that forwards external links to `srxd` without flag injection or starts `srx-ui` when closed.
3. **No external palette summon path:** Users cannot open the Command Palette from OS or window-manager shortcuts because `srx` lacks a fast local IPC summon command.

## Goals

* **G-1 (Daemon-verified deep links):** Parse and classify every external URI inside `srxd` into `Open`, `Stage`, `Confirm`, or `Deny`. Enforce a `Cedar` action and write `srx-audit.db` receipts in under `10 ms` (warm daemon).
* **G-2 (Rate limit and modal defense):** Separate the `500 ms` inter-arrival guard from the `500 ms` Safety Capsule dwell. Restrict terminal OSC 8 links to `Open`.
* **G-3 (Flag-safe cold-start handoff):** Forward OS protocol calls through `srx open-link -- <uri>` to `srxd` over owner-verified local IPC. Never run commands silently.
* **G-4 (Zero-FFI palette summon):** Add `srx palette` over local IPC with a warm round-trip under `5 ms`. Users bind native OS shortcuts with zero `unsafe` hotkey FFI.

## Non-Goals

* **NG-1:** Do not add a 45th Track A crate or any dependency from Track A to Track B.
* **NG-2:** Do not add an auto-execute `srx://run` URI mode.
* **NG-3:** Do not add native hotkey FFI (`RegisterEventHotKey`, `RegisterHotKey`, Wayland D-Bus) or key capture (`CGEventTap`, `IOHIDManager`, `evdev`).
* **NG-4:** Do not duplicate `srx ask`, `DropPasteGuard`, `BackendDriver`, `ocpatch-v1`, `[ext.commands]`, or [ADR-0025](../adr/0025-identity.md) vault sync (see [identity.md](./identity.md)).
* **NG-5:** Do not alter the frozen seven-table `srx-audit.db` schema or `srx-kernel.db`.

## Critical User Journeys (CUJs)

### CUJ 1: External Deep-Link Dispatch Through Daemon Policy

* **Given:** `srxd` and `srx-ui` run on a workstation under `AirgapLocal` or an approved egress tier.
* **When:** An external app sends a `sharbh://v1/` or `srx://` URI to `srxd`.
* **Then:** `Open` navigates read-only, `Stage` prefills input without execution, and `Confirm` opens a Safety Capsule after `Cedar` review. Unknown links and blocked links fail closed with a toast and a `PolicyDecision` audit receipt.

### CUJ 2: Cold-Start OS Protocol Handoff with Flag Isolation

* **Given:** `srx-ui` is closed, and an OS protocol handler receives an external link that starts with `--`.
* **When:** The handler runs `srx open-link -- <uri>`.
* **Then:** The CLI treats `<uri>` as one positional value, not a flag. It dispatches the raw URI to `srxd` and starts `srx-ui` only when no UI client is active.

### CUJ 3: External Palette Summon from an OS Shortcut

* **Given:** A user binds an OS or window-manager shortcut to `srx palette`.
* **When:** The user presses that shortcut or runs `srx palette --query <text> --json`.
* **Then:** `srxd` sends a summon event to the active `srx-ui` Command Palette within `5 ms` (warm IPC) or returns paginated read-only JSON results.

## Technical Plan (Architecture)

All external links and summon requests pass through `srx` and `srxd`. The daemon holds final authority over URI classification, `Cedar` evaluation, approval challenges, and audit receipts.

```mermaid
flowchart TD
  OS["OS Protocol Handler or Shortcut"] --> CLI["srx CLI (open-link -- or palette)"]
  UI["srx-ui (DeepLinkGuard, Osc8LinkGuard)"] --> IPC["Owner-Verified Local IPC"]
  CLI --> IPC
  IPC --> DAEMON["srxd Daemon (URI Parser, Rate Limit, Cedar)"]
  DAEMON -- "Open or Stage" --> PAL["srx-ui View or Command Palette"]
  DAEMON -- "Confirm + Approval ID + Digest" --> CAP["Zone 0 Safety Capsule (500 ms dwell, Esc-immune)"]
  CAP -- "Allow or Deny + Digest" --> DAEMON
  DAEMON -- "Deny or PolicyDecision" --> AUDIT["srx-audit.db (Frozen 7 Tables)"]
```

### 1. Server-Side URI Classification and Grammar

`srx-ui` and `srx open-link -- <uri>` send the raw URI (at most `2048` bytes) to `srxd`. `srxd` parses and classifies the URI under `TrustRank::UntrustedExternal` so a local client cannot downgrade a mode.

| URI Pattern | Link Action Mode | Behavior |
| :--- | :--- | :--- |
| `sharbh://v1/open-workspace` | `Open` | Navigate read-only. Ignore `?q=` for HTTP, AI, and plugin calls. |
| `sharbh://v1/open-session` | `Open` | Focus the target session read-only. |
| `sharbh://v1/review-diff` | `Open` | Show the diff view read-only. |
| `sharbh://v1/show-plan` | `Open` | Show the plan view read-only. |
| `srx://stage/palette?q=<text>` | `Stage` | Prefill the Command Palette input. Never auto-submit. |
| `srx://stage/prompt?q=<text>` | `Stage` | Prefill the composer input. Never auto-submit. |
| `srx://thread/<id>?relay=<url>` | `Confirm` | Block under `AirgapLocal`. Require Safety Capsule and valid relay authority. |
| Any other URI or verb | `Deny` | Reject with toast and audit receipt. |

Reject control characters, BiDi format characters, invalid percent escapes, and invalid UTF-8 before policy evaluation. Check every relay URL authority with `srx_policy::validate_relay_authority`.

### 2. Rate Limits, Single-Flight Safety Capsule, and Two-Phase Approval

Separate two guards that earlier drafts merged:

1. **Inter-arrival guard:** Require at least `500 ms` between accepted links. Apply exponential backoff on repeated rejections, and permit only one active Safety Capsule at a time.
2. **Post-paint dwell guard:** Keep the Safety Capsule confirm button locked for `500 ms` after paint (`VER-SURF-27`). Keep the prompt strictly `Esc`-immune per [workbench.md](./workbench.md) (show the `Esc` micro-hint and bind `Alt+A` only to minimize without a decision). Reject TV-kiosk and voice-only approvals.

Settle every `Confirm` challenge back through `srxd` with the server-issued approval ID and digest. When the user clicks `Allow` or `Deny` (or the `60 s` challenge TTL expires), `srxd` verifies the digest, re-evaluates `Cedar` with the receipt flag, writes the audit receipt, and releases the single-flight lock.

Keep `Osc8LinkGuard` restricted to `Open` links. Terminal escape sequences cannot trigger `Stage` or `Confirm` prompts.

### 3. Cold-Start OS Handoff and External Palette Summon

Track active desktop UI presence through the `"ui"` push subscription topic inside `srxd`. When zero `"ui"` subscribers are active, buffer at most one cold-start deep-link action or challenge in `srxd` with a `15 s` TTL until `srx-ui` subscribes.

`srx open-link -- <uri>` places the untrusted URI after `--` so crafted inputs cannot inject CLI flags. The command validates owner-verified local IPC, dispatches the raw URI to `srxd`, and starts `srx-ui` only when no UI client is active.

`srx palette` wakes the active `srx-ui` Command Palette and accepts optional prefilled text without auto-submit. `srx palette --query <text> --json` runs a read-only paginated query within the inline page budget of the client.

### 4. Audit, Trace Correlation, and Safe Mode

Carry trace context only in the extension bytes of the RPC envelope, never inside DTO fields. Record each deep-link outcome in the frozen seven-table `srx-audit.db` under the policy decision category with a sanitized URI digest.

Under `srx --safe-mode`, keep read-only `Open` and `Stage` links active. Block all `Confirm` deep links and return a denial reason.

## Alternatives Considered

### Alternative A: Client-Parsed Deep-Link Dispatch

* **Pros:** Avoids one local IPC hop before UI navigation.
* **Cons:** A compromised local client can claim `Open` for a `Confirm` or `Deny` URI and bypass daemon checks.
* **Trade-off Rationale:** Server-side re-parse inside `srxd` adds less than `1 ms` on loopback IPC and closes client mode spoof.

### Alternative B: Auto-Execute Deep-Link Mode

* **Pros:** Permits one-click command execution from web pages or scripts.
* **Cons:** Creates a browser-to-host remote execution path and breaks `P-03` human authority.
* **Trade-off Rationale:** Keep external URIs restricted to `Open`, `Stage`, `Confirm`, and `Deny`.

### Alternative C: In-Process Native Global Hotkey FFI or Key Capture

* **Pros:** Captures global shortcuts without user shortcut configuration.
* **Cons:** Conflicts with workspace `unsafe_code = "forbid"`, triggers macOS keylogger permissions, and fails on Wayland.
* **Trade-off Rationale:** `srx palette` works on all three OSes through user-owned native shortcut tools with zero `unsafe` code.

### Alternative D: Keep All Eight Switchblade Workstreams in One Document

* **Pros:** Groups related ideas from one source review inside one file.
* **Cons:** Collides with [workbench.md](./workbench.md), [plugins.md](./plugins.md), [testing.md](./testing.md), [settings.md](./settings.md), and [ADR-0009](../adr/0009-shulini.md).
* **Trade-off Rationale:** Split into this focused `v0.1.0` design plus the follow-up targets listed in Scope Cut and Follow-Up Splits.

## Risks, STRIDE, and FMEA

| Threat or Failure Mode | Class | Mitigation | Signal |
| :--- | :--- | :--- | :--- |
| Client spoofs `LinkActionMode` | `STRIDE: Spoofing` | `srxd` ignores client mode hints and re-parses `raw_uri`. | Mismatch count in `PolicyDecision` receipts |
| Crafted URI injects CLI flags | `STRIDE: Tampering` | `srx open-link -- <uri>` isolates the URI after `--` as one value. | CLI parser error and non-zero exit |
| Repeated links flood Zone 0 modals | `STRIDE: DoS` | `500 ms` inter-arrival cap, burst backoff, and single-flight lock with `60 s` TTL. | Rate-limit drop counter in `srx doctor --json` |
| Terminal OSC 8 requests `Stage` or `Confirm` | `STRIDE: EoP` | `Cedar` forbids `TerminalOsc8` on any mode except `open`. | Denied `PolicyDecision` receipt |
| Raw URI leaks secrets to audit logs | `STRIDE: InfoDisc` | Store only sanitized URI digest and verb metadata in `srx-audit.db`. | `PolicyDecision` payload check |
| Operator denies external action | `STRIDE: Repudiation` | Write hash-chained `PolicyDecision` receipts for `Open`, `Stage`, `Confirm`, and `Deny`. | `srx-audit.db` chain check |
| Palette query exceeds inline IPC cap | `FMEA` | Paginate results under the `48 KiB` inline page limit of the client. | Response includes `next_cursor` |
| Cold-start opens two `srx-ui` windows | `FMEA` | `srxd` checks active `"ui"` subscribers before spawn and buffers one action (`15 s` TTL). | Single `"ui"` subscriber count in `srxd` |

## Non-Functional Requirements

### Security and Privacy

* Treat every external URI as `TrustRank::UntrustedExternal` and re-parse it inside `srxd`.
* Enforce the `500 ms` post-paint Safety Capsule dwell and `Esc`-immunity (`VER-SURF-27`) on every `Confirm` link.
* Reject non-human, TV-kiosk, voice-only, and non-`Open` `TerminalOsc8` requests in `Cedar`.
* Keep `srx-audit.db` frozen at seven tables and write only sanitized URI digests.

### Performance and Latency

* Warm daemon URI parse and `Cedar` evaluation: under `10 ms`.
* Warm `srx palette` local IPC round-trip: under `5 ms`.
* Frame 0 of the cold desktop UI stays anchored to `< 100 ms` per [workbench.md](./workbench.md).

### Rollout and Rollback

* Gate new RPCs behind one additive wire capability bit that preserves `N-1` compatibility per [proto.md](../specs/proto.md).
* Ship zero database migrations and zero changes to `srx-kernel.db` or `srx-audit.db`.
* Use `srx --safe-mode` to disable `Confirm` deep links immediately without a restart of `srxd` storage.

## Detailed Implementation Plan

### Wire Contract and Cedar Schema Details

Allocate unused protocol identifiers in [proto.md](../specs/proto.md) after `CapFlags::ASSURANCE_V1 = 1 << 49` and `CMD_CHAT_BACKEND_LIST = 0x00F3` ([workbench.md](./workbench.md)):

* **Capability flag:** `CapFlags::SUMMON_DISPATCH_V1 = 1 << 50`.
* **JSON enum encoding:** Encode `LinkActionMode`, `DeepLinkSource`, and `DeepLinkTarget` with `#[serde(rename_all = "kebab-case")]` and `#[serde(deny_unknown_fields)]`. Mirror `0x00F4..=0x00F6` in `rpc_kind` inside `crates/srx-proto/src/version.rs`.
* **Lane isolation:** Add bounded `srxd::rpc_lanes::Lane::UiIngress` (`4` permits, drained in `drain_then_close`, with an internal mutex for the single-flight guard). Keep `Lane::Control` strictly for `CMD_PING` and `CMD_SHUTDOWN`, and keep `Lane::Serial` free of UI ingress.
* **Opcodes (`0x00F4..=0x00F6` on `Lane::UiIngress`):**
  * `0x00F4` (`CMD_PALETTE_SUMMON`): `PaletteSummonReq { query: Option<String> }` (`<= 1024` bytes, zero auto-execute). Returns `PaletteSummonResp { delivered: bool }`.
  * `0x00F5` (`CMD_DEEP_LINK_DISPATCH`): `DeepLinkDispatchReq { raw_uri: String, source: DeepLinkSource }` (`<= 2048` bytes; `OsHandler`, `DesktopUi`, `TerminalOsc8`). Returns `DeepLinkDispatchResp { mode: LinkActionMode, action: Option<DeepLinkTarget>, approval_id: Option<String>, challenge_blake3: Option<[u8; 32]>, deny_reason: Option<String> }`.
  * `0x00F6` (`CMD_PALETTE_QUERY`): `PaletteQueryReq { query: String, cursor: Option<String>, limit: u16 }` (`limit <= 64`). Returns `PaletteQueryResp { items: Vec<PaletteEntry>, next_cursor: Option<String> }` capped at `MAX_CLIENT_INLINE_PAGE_BYTES` (`48 KiB`).
* **Payload structs:**
  * `DeepLinkTarget`: `OpenWorkspace { path }`, `OpenSession { id }`, `ReviewDiff { id }`, `ShowPlan { id }`, `StagePalette { query }`, `StagePrompt { query }`, `JoinThread { thread_id, relay_url }`.
  * `PaletteEntry`: `{ id: String, title: String, kind: String, workspace: Option<String> }`.
* **Two-phase `Confirm` settlement:** Reuse `CMD_APPROVAL_DECIDE` (`0x0051`) with `approval_id` and `challenge_blake3` (`60 s` TTL). Release the single-flight lock on settlement or TTL expiry.
* **UI presence topic:** Register desktop UI clients on `CMD_EVENTS_SUBSCRIBE` (`0x00CE`) topic `"ui"`. Buffer at most one cold-start pending action (`15 s` TTL) until a `"ui"` subscriber attaches.
* **Trace context and audit:** Carry `EXT_TAG_TRACE_CTX` (`0x0001`, `24` bytes) only in `RpcEnvelope::ext_bytes`. Reuse `AuditCategory::PolicyDecision` in `crates/srx-kernel/src/audit.rs`.
* **Cedar schema (`crates/srx-policy/schema/srx.cedarschema`):**
  * Entity: `DeepLink = { scheme: String, verb: String, mode: String, source: String, host: String, hasApprovalReceipt: Bool };`.
  * Action: bare UID `action InvokeDeepLink appliesTo { principal: [User, Agent, Worker, Plugin, Peer], resource: [DeepLink], context: SecurityContext };`.
* **Cedar policy (`crates/srx-policy/policies/baseline.cedar`):**
  * Do not add a redundant `permit` rule because `base-permit-safe-defaults` permits by default.
  * Add strict `forbid` rules for non-`User` principals and unrecognized modes (`!(resource.mode in ["open", "stage", "confirm"])`).
  * Add strict `forbid` rules for `resource.source == "TerminalOsc8" && resource.mode != "open"`, `Confirm` without `hasApprovalReceipt`, and `thread` links under `AirgapLocal`.
  * Add `Srx::Action::"InvokeDeepLink"` to `inv-4-voice-only-mutation` so voice-only `Confirm` requests fail closed.

### Target Files to Create and Modify

Execute Wave 1 before Wave 2. Wave 1 must compile and pass all Wave 1 tests before Wave 2 starts.

1. **[crates/srx-proto/src/version.rs](../crates/srx-proto/src/version.rs), [crates/srx-proto/src/daemon_rpc.rs](../crates/srx-proto/src/daemon_rpc.rs), and [specs/proto.md](../specs/proto.md)** (**Modify** — Wave 1): Add `CapFlags::SUMMON_DISPATCH_V1 = 1 << 50`. Mirror `0x00F4..=0x00F6` in `rpc_kind`. Define `LinkActionMode`, `DeepLinkSource`, `DeepLinkTarget`, `PaletteEntry`, and all JSON DTOs above.
2. **[crates/srx-policy/schema/srx.cedarschema](../crates/srx-policy/schema/srx.cedarschema), [crates/srx-policy/policies/baseline.cedar](../crates/srx-policy/policies/baseline.cedar), [crates/srx-policy/src/engine.rs](../crates/srx-policy/src/engine.rs), and [crates/srx-policy/src/lib.rs](../crates/srx-policy/src/lib.rs)** (**Modify** — Wave 1): Add entity `DeepLink` with `source: String` and bare action `InvokeDeepLink`. Add the strict `forbid` rules above and add `InvokeDeepLink` to `inv-4-voice-only-mutation`. Populate `source` in `build_entities` and re-export the `DeepLink` entity struct from `lib.rs`.
3. **[crates/srxd/src/lib.rs](../crates/srxd/src/lib.rs), [crates/srxd/src/server.rs](../crates/srxd/src/server.rs), and [crates/srxd/src/rpc_lanes.rs](../crates/srxd/src/rpc_lanes.rs)** (**Modify** — Wave 1): Add `Lane::UiIngress` (`4` permits) for `0x00F4..=0x00F6` and drain it in `drain_then_close`. Re-parse `raw_uri` in `DaemonRuntime`. Evaluate `InvokeDeepLink`. Register pending `Confirm` approvals (`approval_id`, `challenge_blake3`, `60 s` TTL) and settle through `CMD_APPROVAL_DECIDE`. Track `"ui"` subscribers (`0x00CE`) and hold at most one cold-start pending action (`15 s` TTL). Write `AuditCategory::PolicyDecision` receipts.
4. **[crates/srx-ui/src/security.rs](../crates/srx-ui/src/security.rs) and [crates/srx-ui/src/lib.rs](../crates/srx-ui/src/lib.rs)** (**Modify** — Wave 1): Align `DeepLinkGuard` to `Open`, `Stage`, `Confirm`, and `Deny`. Separate the `500 ms` inter-arrival guard from the `500 ms` post-paint dwell. Restrict `Osc8LinkGuard` to `Open`. Forward raw URIs to `srxd` and update explicit `pub use security::{...}` re-exports.
5. **[crates/srx-ui/src/shell.rs](../crates/srx-ui/src/shell.rs), [crates/srx-ui/src/daemon.rs](../crates/srx-ui/src/daemon.rs), [crates/srx-ui/src/gpui_app.rs](../crates/srx-ui/src/gpui_app.rs), [crates/srx-ui/src/gpui/palette.rs](../crates/srx-ui/src/gpui/palette.rs), and [crates/srx-ui/src/gpui/capsule.rs](../crates/srx-ui/src/gpui/capsule.rs)** (**Modify** — Wave 1): Subscribe to `"ui"` on `0x00CE`. Reveal and prefill `palette_query` on `CMD_PALETTE_SUMMON`. Render server-issued `Confirm` Safety Capsule prompts (`Esc`-immune, `Alt+A` minimize only). Submit `Allow` or `Deny` with `approval_id` and `challenge_blake3` to `CMD_APPROVAL_DECIDE`.
6. **`crates/srx-ui/tests/deep_link_modes.rs`** (**Create** — Wave 1): Test all four modes, the `2048`-byte cap, BiDi rejection, rate limit, burst backoff, `Esc`-immunity, and `Osc8LinkGuard` restriction.
7. **`crates/srxd/tests/deep_link_dispatch.rs`** (**Create** — Wave 1): Test server re-parse, strict `Cedar` `forbid` rules, `TerminalOsc8` `Stage`/`Confirm` denials, voice-only denial, two-phase `CMD_APPROVAL_DECIDE` settlement, `60 s` TTL unlock, cold-start `"ui"` buffer (`15 s` TTL), `48 KiB` pagination, and `--safe-mode` blocks.
8. **[crates/srx/src/main.rs](../crates/srx/src/main.rs), [crates/srx/src/client.rs](../crates/srx/src/client.rs), and `crates/srx/src/palette.rs` (Create)** (**Modify / Create** — Wave 2): Add `srx palette [--query <text>] [--json]` and `srx open-link -- <raw-uri>`. Keep the `srx ask` alias on `Chat` untouched. Pass `--safe-mode` in `ensure_daemon_running` (`client.rs`). Add a protocol-handler check to `cmd_doctor` in `main.rs`.
9. **`crates/srx/tests/palette_and_open_link.rs`** (**Create** — Wave 2): Test `srx palette` IPC round-trip, `--json` pagination, and `srx open-link -- <uri>` resistance to `--safe-mode` and `--config` flag injection.
10. **[design/workbench.md](./workbench.md) and [design/README.md](./README.md)** (**Modify** — Wave 2): Link this specification from the deep-link and palette sections of [workbench.md](./workbench.md). Update the index row in [design/README.md](./README.md).

### Verification Plan

* **Build and Crate Walls:** Run `cargo check --workspace`. Run `cargo xtask gui wall` and `cargo xtask validate`.
* **Unit and Integration Tests:** Run `cargo test -p srx-proto -p srx-policy -p srxd -p srx`. Run `cargo test -p srx-ui --features gpui-headless`.
* **Line Coverage:** Run `cargo llvm-cov -p srx-proto -p srx-policy -p srxd -p srx -p srx-ui --features gpui-headless --summary-only`. Keep line coverage at or above `80%` on new modules.
* **Static Analysis and Documentation:** Run `cargo clippy --workspace --all-targets -- -D warnings`. Run `cargo xtask docs check`.
* **Latency Bounds:** Run `cargo test -p srxd --test deep_link_dispatch -- --nocapture` to confirm warm deep-link review under `10 ms`. Run `cargo test -p srx --test palette_and_open_link -- --nocapture` to confirm warm `srx palette` round-trip under `5 ms`.

### Delivery Status

All Switchblade Wave 1, Wave 2, and live desktop push subscriber changes landed on `main`.

* **Dossier and spec amendments (`28cabf95e`):** Added `dossiers/switchblade/README.md` with all six analytical frameworks and folded spec references.
* **Wave 1 (`47c0d61d6`):** Added `CapFlags::SUMMON_DISPATCH_V1`, `0x00F4..=0x00F6`, `InvokeDeepLink` `Cedar` rules, `Lane::UiIngress`, `srxd` ingress, and `srx-ui` guards.
* **Wave 2 (`468d1ab27`):** Added `srx palette`, flag-safe `srx open-link -- <uri>`, `--safe-mode` daemon propagation, and `srx doctor` probes.
* **Live desktop subscriber (`110edb039`):** Wired zero-`tokio` `"ui"` topic subscriber (`0x00CE`) into `SharbhDesktopView` with `INV-SURF-10` TV kiosk guards.

## Additional Resources

* [Switchblade Website](https://anoma.ly/switchblade/)
* [anomalyco/switchblade Repository](https://github.com/anomalyco/switchblade)
* [Consolidated Review Report](./reviews/switchblade/consolidated_review_report.md)
* [SharbhDev/prangri](https://github.com/SharbhDev/prangri)
* [SharbhDev/shulni](https://github.com/SharbhDev/shulni)

## Future Improvements

* **Folded `v0.1.0` work (Implemented):** `validate_canonical_plugin_id` (`srx-proto`), `WasmHostDispatcher` lock release (`srx-wasm`, [plugins.md](./plugins.md)), `ConfigSyncScope` (`srx-proto`, `srx-kernel`, `srx config inspect`, [settings.md](./settings.md)), and `proptest` state sweeps (`srx-kit`, [testing.md](./testing.md)).
* **Split `v0.2.0+` updater RFC (Implemented):** [design/updater.md](./updater.md) and [ADR-0043](../adr/0043-updater.md) ship Waves A–D, staged fleet rollouts, and hybrid PQC release signatures.
* **Split Track B launcher addendum (`Proposed`, gated on `G0`, `G2`, `G14`):** `Active Pointer` stubs track [Tantrh/prangri ADR-0019](https://github.com/Tantrh/prangri/blob/main/adr/0019-desktop-launcher.md) and [Tantrh/shulni ADR-0015](https://github.com/Tantrh/shulni/blob/main/adr/0015-desktop-launcher-seam.md).
* **Switchblade dossier (Implemented):** [dossiers/switchblade/README.md](../dossiers/switchblade/README.md) documents all six required analytical frameworks.

## Research Evidence Base

| Paper | Authors / Year / Title | Relation | Domain | Application in This Design |
| :--- | :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | Cutler et al. (2024), *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization* | `adopt` | [security](../research/security.md) | Grounds strict schema checks and fail-closed `forbid` rules on `InvokeDeepLink`. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | Miller (1968), *Response time in man-computer conversational transactions* | `adopt` | [editor](../research/editor.md) | Grounds the `< 100 ms` Frame 0 budget and sub-`10 ms` warm summon targets. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | Boucher, Anderson (2021), *Trojan Source: Invisible Vulnerabilities* | `threat` | [editor](../research/editor.md) | Requires BiDi and control character checks on every external URI before policy review. |

---

*Drafted and refined with EGM*
