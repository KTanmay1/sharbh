# Sharbh Split-Tier Browser Takeover and Mandrh Viewport Protocol (`v0.4`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Implemented (v0.4 Track A Complete; Live Tier B Mandrh AF_UNIX Bridge Landed)
* **Date:** `2026-12-28`
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Bots Phase 0/1](./bots.md) | [Team Spaces (`v0.3`)](./spaces.md) | [Frontier Brief](./frontier.md) | [HTML Engine](./html.md) | [ADR-0033](../adr/0033-mandrh.md) | [ADR-0034](../adr/0034-rings.md) | [ADR-0037](../adr/0037-browser.md) | [ADR-0057](../adr/0057-html.md)

---

## Overview

This document defines the `v0.4` design for interactive browser takeover, `Mandrh` `Tier1MicroVm` viewport streams, and the OpenAPI AOT trigger gate. It preserves Sharbh's clean-room license boundary and static zero-JS `srx-webview` default. Note that `Version: 0.0.1` is the repository version, while `v0.1.0` through `v0.4` are milestone labels.

Three decisions anchor this RFC:

* **Split-Tier Browser Execution:** Static rasterizers remain the default in `srx-webview`. Tier A uses opt-in out-of-process Chromium `Interop` with a strict per-method CDP allowlist. Tier B escalates unverified or hostile origins to `Mandrh` `Tier1MicroVm` (`Firecracker`).
* **Disjoint Viewport Opcodes:** Keep [ADR-0033](../adr/0033-mandrh.md) `MANDRH_RANGE` (`0x0D90..=0x0D9F`) unchanged. Allocate disjoint range `0x0DA0..=0x0DAF` (`VIEWPORT_RANGE`) under `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`).
* **Non-Browser YAGNI Appendix:** Defer OpenAPI AOT compilation behind a `>= 3`-workflow trigger and keep native IMAP, SMTP, and JMAP clients out of scope.

---

## Glossary and Baseline Primitives

| Term | Definition |
| :--- | :--- |
| `BrowserProfileId` | Validated ASCII `[a-z0-9_-]` profile ID (`1..=64` bytes) in `crates/srx-webview/src/types.rs`. |
| `ProfileStorageLayout` | Isolated `0700` cookies, cache, and storage directory layout in `crates/srx-webview/src/profile.rs`. |
| `IsolatedWebviewEngine` | Default static webview runtime in `crates/srx-webview/src/profile.rs`. |
| `ElementRef` | Ephemeral `@eN` accessibility handle bound to `frame_epoch` in `crates/srx-webview/src/types.rs`. |
| `WebviewApprovalReceipt` | Single-use Ed25519 receipt in `crates/srx-policy/src/gate.rs` verified via `verify_webview_approval_receipt`. |
| `ExpectedWebviewApproval` | Expected scope struct in `crates/srx-policy/src/gate.rs` checked against each receipt. |
| `Tier A` | Opt-in out-of-process external Chromium `Interop` for operator-allowlisted origins only. |
| `Tier B` | Hostile-origin isolation inside `Mandrh` `Tier1MicroVm` (`Firecracker` + `fork_world()`). |
| `CDP` | Chrome DevTools Protocol restricted to a default-deny per-method allowlist over `--remote-debugging-pipe`. |
| `SHM_VIEWPORT_V1` | Existing `CapFlags` bit `1 << 1` in `crates/srx-proto/src/version.rs` for host-owned shared-memory viewports. |
| `MANDRH_RANGE` | Reserved host substrate RPC range `0x0D90..=0x0D9F` in [ADR-0033](../adr/0033-mandrh.md). |
| `VIEWPORT_RANGE` | Allocated disjoint opcode range `0x0DA0..=0x0DAF` below `TEAM_SPACES_RANGE_START = 0x0DC0`. |
| `CapFlags::BROWSER_VIEWPORT_V1` | Allocated `CapFlags` bit `1 << 47` (after `TEAM_SPACES_V1` `1 << 46`). |
| `OpenAPI AOT` | Offline code generation from pinned SHA-256 OpenAPI 3.1 specs into typed tool schemas. |

---

## The Problem

`IsolatedWebviewEngine` in `srx-webview` ships pure-Rust static rasterizers (`resvg`, `hayro`, `image`, `miniz_oxide`) with no HTML or JavaScript engine. Real enterprise portals sometimes require JavaScript, human 2FA sign-in, or hostile-origin browsing.

Linking `MPL-2.0` engines (Gecko or Servo) or `LGPL`/`GPL` libraries into Sharbh violates `AGENTS.md` license allowlists. Passing unfiltered CDP access, host cookies, or raw guest memory to an agent breaks prompt-injection and credential containment.

---

## Goals

* Keep `srx-webview` static rasterizers as the zero-JS default baseline.
* Enforce clean-room license walls with zero `MPL-2.0`, `LGPL`, or `GPL` browser linkage in core crates.
* Classify all unverified external origins as hostile by default (fail-closed); allow Tier A only for operator-signed allowlisted origins.
* Isolate Tier A Chromium in an `L4` mediator using `--remote-debugging-pipe`, ephemeral `0700` profiles, and a strict per-method CDP allowlist.
* Require bounded `virtio-vsock` dirty-rect pixel transfer into a host-owned `SHM_VIEWPORT_V1` ring buffer for Tier B (never direct guest memory mapping).
* Enforce one-way `mandrh -> sharbh` consumption with verified `EXT_TAG_MANDRH_ATTEST` (`0x0007`) and fail-closed refusal on non-Linux hosts without `Mandrh`.
* Close the existing `WebviewApprovalReceipt` prerequisite bugs before `v0.4` starts (same-origin `SubmitForm`, wall-clock `now_ns`, and `v2` `action_digest`).
* Define a complete takeover state machine and six-surface matrix (denying `TvKiosk`).

---

## Non-Goals

* Embedding Chromium, Gecko, Servo, or WebKit inside Track A Sharbh crates.
* Running a CDP WebSocket/JSON-RPC parser inside `srxd` (`L0`, keeping `K-INV-15` intact).
* Passing `--no-sandbox` or `--remote-debugging-port` to Tier A Chromium.
* Automated bypass of CAPTCHAs, anti-bot gates, or 2FA challenges.
* Inheriting host user cookies, extensions, keychains, or saved passwords — or transferring cookies between Tier A and Tier B.
* Modifying `MANDRH_RANGE` (`0x0D90..=0x0D9F`) or `DRIVE_RANGE` (`0x0E00..=0x0EFF`).
* Adding Track A build or runtime dependencies on `./mandrh/`.
* Native IMAP, SMTP, or HTTPS JMAP mail clients.

---

## Open Questions

Four gates remain open before `v0.4` implementation starts:

1. **Remaining receipt hardening (`v0.4`):** Unconditional `SubmitForm` verification, wall-clock `now_ns`, CSPRNG `webview_instance_id`, and `webview_action_digest_v2` are implemented in `srx-webview` and `srx-policy`. Full `v2` form/file-body wiring and persistent nonce custody remain open for `v0.4`.
2. **Release and ADR gates:** Confirm `v0.1.0` `ADEMark` receipts, `v0.3` [spaces.md](./spaces.md) stability, `MN-1` `Mandrh` readiness, and a dedicated `v0.4` ADR accepting `VIEWPORT_RANGE` and `CapFlags::BROWSER_VIEWPORT_V1`.
3. **macOS/Windows Tier B parity:** Decide whether non-Linux operators connect to a remote attested Linux `Mandrh` host or refuse Tier B locally until `bhyve`/WHP parity passes.
4. **Tier A browser binary pinning:** Define operator verification rules (path allowlist and signature check) for externally installed Chromium binaries.

---

## Critical User Journeys (CUJs)

### `BRW-CUJ-1`: Tier A Opt-In Chromium With Human Takeover

* **Given:** An operator signs an origin allowlist entry for one `BrowserProfileId` (`client-a`) and opts into Tier A.
* **When:** The portal presents sign-in, 2FA, or a CAPTCHA check.
* **Then:** The mediator enters `HumanTakeoverRequested` and halts agent input. The human signs in directly in the visible UI. Cookies stay sealed inside the ephemeral `0700` profile.

### `BRW-CUJ-2`: Tier B Hostile-Origin Escalation to `Mandrh`

* **Given:** A workflow targets an unverified origin outside the Tier A allowlist on a Linux host with attested `Mandrh`.
* **When:** Policy routes navigation to Tier B `Mandrh` `Tier1MicroVm`.
* **Then:** `Mandrh` boots a disposable rootfs inside `Firecracker` and sends bounded dirty-rect pixel frames over `virtio-vsock` (`0x0DA0..=0x0DAF`). The host copies validated pixels into a host-owned `SHM_VIEWPORT_V1` buffer. Zero guest DOM scripts execute on the host.

### `BRW-CUJ-3`: Receipt-Gated Post-Takeover Submit

* **Given:** The human completes takeover, clicks Resume, and the mediator advances `frame_epoch` and snapshots a new DOM hash.
* **When:** The agent requests `WebviewAction::SubmitForm` (same-origin or cross-origin) or `WebviewAction::FileUpload`.
* **Then:** `verify_webview_approval_receipt` checks a fresh single-use Ed25519 `WebviewApprovalReceipt` using wall-clock `now_ns` and `v2` `action_digest`. Expired or replayed receipts fail closed.

---

## Technical Plan (Architecture)

An `L4` mediator process owns Tier A CDP pipes so `srxd` (`L0`) stays free of HTTP/WebSocket parsers (`K-INV-15`).

```mermaid
flowchart LR
    BOT["srx-bots (L4 Agent Turn)"] -->|"UDS IPC + Cedar"| SRXD["srxd (L0 Policy & Receipt Gate)"]
    SRXD -->|"Default Zero-JS"| WV["srx-webview (Static Rasterizers)"]
    SRXD -->|"Tier A IPC"| MED["L4 CDP Mediator"]
    MED -->|"--remote-debugging-pipe"| CDP["External Chromium (0700 + Allowlist)"]
    CDP -->|"Egress-Only Proxy"| PROXY["srx-proxy (SSRF Deny, No API Tokens)"]
    SRXD -->|"Attested Endpoint (0x0DA0..=0x0DAF)"| MN["Mandrh Tier1MicroVm (./mandrh)"]
    MN -->|"virtio-vsock Dirty Rects"| SHM["Host SHM_VIEWPORT_V1 Ring"]
    SHM -->|"Pixels Only"| UI["Host Visible UI (Human Takeover)"]
```

### 1. Default-Hostile Origin Policy and Tier A CDP Lockdown

* **License wall:** Keep core Sharbh `Apache-2.0` with allowlisted crates. Exclude `MPL-2.0` (Gecko/Servo) and `LGPL`/`GPL` linkage from core crates.
* **Fail-closed origin policy:** Treat every unverified external origin as hostile by default. Allow Tier A only for origins inside an operator-signed allowlist per `BrowserProfileId`. Abort (or escalate to a clean Tier B session with zero cookie transfer) on any redirect, popup, or third-party subframe outside the allowlist.
* **Transport and launch lockdown (`L4` mediator):**
  * Use `--remote-debugging-pipe` on inherited anonymous FDs only; ban `--remote-debugging-port`.
  * Forbid `--no-sandbox`; isolate an ephemeral `0700` `--user-data-dir` via `srx-sys::ConfinedDir` with `O_NOFOLLOW` and `SIGKILL`-safe orphan cleanup on crash.
  * Pass `--disable-extensions`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-background-networking`, `--disable-sync`, `--disable-translate`, `--use-mock-keychain`, `--password-store=basic`, `--proxy-bypass-list=""`, `--disable-features=FileSystemAccessAPI,WebUSB,WebHID,WebBluetooth`, and `--host-resolver-rules`.
* **Default-deny per-method CDP allowlist:** Permit only exact `Domain.method` calls (`Page.navigate` with `https://` / registered flat `.localhost` check, `Accessibility.getFullAXTree`, `DOM.getBoxModel`, and scoped `Input` only inside `AgentDriving` with omnibox/clipboard/`Enter`-submit disabled). Reject all unknown methods fail-closed, including `Page.addScriptToEvaluateOnNewDocument`, `Page.createIsolatedWorld`, `Page.setDownloadBehavior`, `Page.setDocumentContent`, `Page.printToPDF`, `Page.getResourceContent`, `Page.captureSnapshot`, and all `Runtime.*`, `Target.*`, `Browser.*`, `Storage.*`, `Fetch.*`, and `Network.*` mutations.
* **Separated `srx-proxy` browser egress:** Route Tier A browser traffic through an egress-only `srx-proxy` mode that denies RFC1918, link-local, loopback, and metadata (`169.254.169.254`) targets and injects zero brokered API tokens.

### 2. Human Takeover State Machine and Receipt Hardening

Enforce an explicit state machine inside the mediator and `srxd`:

| State | Allowed Transitions | Behavior |
| :--- | :--- | :--- |
| `AgentDriving` | `HumanTakeoverRequested`, `Cancelled`, `BrowserCrashed` | Read bounded `@eN` `ElementRef` handles tied to `frame_epoch` and DOM snapshot hash. |
| `HumanTakeoverRequested` | `HumanDriving`, `TimedOut`, `Cancelled`, `BrowserCrashed` | Halt agent input and detach CDP mutation routes immediately. |
| `HumanDriving` | `AgentResumeApproved`, `OriginChangedDuringHumanDriving`, `TimedOut`, `Cancelled`, `BrowserCrashed` | Human interacts directly in visible UI; block `window.open`/downloads outside ephemeral `0700` dir. |
| `AgentResumeApproved` | `AgentDriving` (read-only), `Cancelled` | Advance `frame_epoch`, clear stale `@eN` handles, compute fresh DOM hash, re-enable inspection. |
| Terminal (`Cancelled`, `TimedOut`, `BrowserCrashed`, `OriginChangedDuringHumanDriving`, `Revoked`) | Session teardown | `SIGKILL` child, scrub ephemeral `0700` dir, emit audit row. |

* **Post-takeover taint and scrubbing:** Tag all post-takeover `@eN` labels, DOM snippets, and screenshots as `TrustRank::UntrustedExternal` (`0`). Run `LinearSecretMatcher` before any data returns to an agent prompt.
* **Receipt prerequisites (`WebviewApprovalReceipt`):** Require verification on **both** same-origin and cross-origin `SubmitForm` and all `FileUpload` actions. Pass wall-clock `now_ns` (never `last_nav_ns`). Expand `webview_action_digest` to `v2` binding `(profile_id, kind, handle, method, target_url_sha256, form_payload_sha256, upload_content_sha256)`. Generate `webview_instance_id` from CSPRNG. Sign receipts inside a trusted UI key boundary unreachable from agents, with `<= 60 s` TTL and persistent/restart-invalidated nonce storage.
* **Six-surface takeover matrix:**

| Surface | Takeover Behavior |
| :--- | :--- |
| Desktop GUI | Visible viewport inside host UI for `HumanDriving` and receipt confirmation. |
| `CLI` / `TUI` | Pause cleanly to `RequireApproval` and wait for desktop/mobile takeover. |
| `srx-web` (`0 B JS`) | Read-only status and pause notification; no live browser takeover. |
| `srx-mobile` (`ABI v1`) | Read-only alert and receipt confirmation (no interactive viewport). |
| `TvKiosk` | Fail closed via `Cedar` `inv-19b` (deny takeover, resume, and submit). |

### 3. Tier B `Mandrh` Viewport Protocol and `./mandrh/` Boundary

* **One-way `ADR-0033` endpoint:** Keep `MANDRH_RANGE` (`0x0D90..=0x0D9F`) unchanged and keep zero Track A dependency on `./mandrh/`. Connect to an optional operator-configured `Mandrh` endpoint only after verifying `CapFlags::MANDRH_HOST_V1` (`1 << 37`), `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`), and `EXT_TAG_MANDRH_ATTEST` (`0x0007`). When `Mandrh` or Linux KVM is absent, fail closed (never downgrade silently to Tier A).
* **Bounded `virtio-vsock` pixel stream:** Firecracker isolates guest memory with no `virtio-gpu`, so raw POSIX SHM cannot cross the hypervisor boundary. Stream bounded dirty-rect frames over `virtio-vsock` (max `4096×4096`, max `64` rects/frame, max `30 FPS`, max `32 MiB/s`), validate headers, treat bytes as `TrustRank::UntrustedExternal` (`0`), and copy pixels into a **host-owned** `SHM_VIEWPORT_V1` ring buffer.
* **Guest egress isolation:** Route Tier B egress strictly over `virtio-vsock` to host `srx-proxy` with SSRF deny rules, byte/request quotas, and zero direct guest LAN or internet interface.
* **Cedar invariants:** Add `inv-19a` (Tier A requires signed origin allowlist; unverified origins route to Tier B or fail closed) and `inv-19b` (deny `TvKiosk` takeover, resume, and submit).
* **Candidate wire table (`VIEWPORT_RANGE`, proposed — zero code edits pre-acceptance):**

| Opcode | Name | Direction | `SocketPlane` | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x0DA0` | `CMD_VIEWPORT_OPEN` | Host to Guest | `Client \| Admin` | Open disposable viewport session with resolution caps. |
| `0x0DA1` | `CMD_VIEWPORT_FRAME_ACK` | Host to Guest | `Client \| Admin` | Return flow-control credit after host ring copy. |
| `0x0DA2` | `CMD_VIEWPORT_INPUT` | Host to Guest | `Client \| Admin` | Forward bounded human input during `HumanDriving`. |
| `0x0DA3` | `CMD_VIEWPORT_TAKEOVER` | Host to Guest | `Client \| Admin` | Request `HumanTakeoverRequested` pause on guest agent. |
| `0x0DA4` | `CMD_VIEWPORT_RESUME` | Host to Guest | `Client \| Admin` | Advance `frame_epoch` and resume read-only inspection. |
| `0x0DA5` | `CMD_VIEWPORT_CLOSE` | Host to Guest | `Client \| Admin` | Tear down disposable rootfs and zero ring buffer. |

### 4. Appendix (Non-Browser YAGNI Gates): OpenAPI AOT and JMAP

* **OpenAPI AOT deferred:** Do not build an OpenAPI compiler until `>= 3` target enterprise workflows lack MCP servers. When triggered, accept offline pinned SHA-256 OpenAPI 3.1 specs only, cap `$ref` depth and schema size, sanitize description strings at `TrustRank::UntrustedExternal`, pin allowlisted `servers[]` origins via `srx-proxy`, and tag generated tools `ActionRisk::ExternalMutation` by default.
* **Native mail clients excluded:** Keep IMAP, SMTP, and HTTPS JMAP clients permanently outside Sharbh core. Use optional MCP servers or `FF-104` webhook bridges as `Interop`.

---

## Alternatives Considered

### Link Servo (`MPL-2.0`) or Embedded CEF Inside `srx-webview`

* **Pros:** Native in-process HTML and JS without an external browser binary.
* **Cons:** Violates Sharbh's license allowlist (`MPL-2.0`) and expands in-process memory-safety blast radius.
* **Rationale:** Keep `srx-webview` static; delegate JS portals to isolated external Tier A Chromium (`Interop`) or Tier B `Mandrh`.

### WebDriver BiDi or Out-of-Process Firefox/Gecko `Interop`

* **Pros:** Cross-browser standards path mentioned in [frontier.md](./frontier.md) without Chromium lock-in.
* **Cons:** Larger feature variance for accessibility-ref parity and extra launch lockdown flags to maintain.
* **Rationale:** Start Tier A with Chromium `--remote-debugging-pipe`; keep BiDi/Firefox as a future `Interop` adapter behind the same mediator trait.

### Tier B-Only (Drop Host Tier A Chromium)

* **Pros:** Eliminates host Chromium attack surface completely on Linux.
* **Cons:** Requires Linux KVM and `Mandrh` on every developer laptop; blocks macOS/Windows local portals.
* **Rationale:** Keep opt-in allowlisted Tier A for operator-trusted portals and require Tier B for all unverified origins.

### Reuse `MANDRH_RANGE` (`0x0D90..=0x0D9F`) for Viewport Frames

* **Pros:** Keeps all `Mandrh` opcodes inside one contiguous block.
* **Cons:** Collides with host-attestation and `UKI` opcodes (`0x0D90..=0x0D96`).
* **Rationale:** Propose disjoint `VIEWPORT_RANGE` (`0x0DA0..=0x0DAF`) under `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`).

### Automate CAPTCHA Solving or Inherit Host Cookies

* **Pros:** Removes manual sign-in steps.
* **Cons:** Violates safety boundaries and exposes all host cookies to prompt injection.
* **Rationale:** Require `HumanTakeoverRequested` -> `HumanDriving` in visible UI with zero cookie inheritance.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Same-origin `SubmitForm` or stale `last_nav_ns` bypasses receipt | Unauthorized mutation | Require receipts on all submits, pass wall-clock `now_ns`, and bind `v2` `action_digest`. |
| `Page.*` or `Input.*` escapes CDP controls | Arbitrary JS, download, or SSRF | Strict default-deny per-method allowlist; ban `addScriptToEvaluateOnNewDocument`, `setDownloadBehavior`, and clipboard/omnibox keys. |
| Local process hijacks CDP port or DNS/WebRTC leaks | Full takeover bypass | `--remote-debugging-pipe` only, `--disable-quic`, WebRTC proxy policy, and SSRF-denying `srx-proxy`. |
| Cross-origin redirect hits Tier A | Hostile JS on host Chromium | Default-hostile origin allowlist; abort or escalate to clean Tier B with zero cookie transfer. |
| Post-takeover DOM mutation or `ReplayCacheFull` DoS | Wrong click or blocked approvals | Fresh DOM hash on resume, `<= 60 s` receipt TTL, persistent/restart-invalidated nonce store. |
| Compromised Tier B guest attacks host UI or LAN | Host escape or LAN scan | Bounded `virtio-vsock` copy into host-owned `SHM_VIEWPORT_V1`, `UntrustedExternal` tags, and SSRF-denying `virtio-vsock` proxy. |

---

## Non-Functional Requirements

* **Default baseline:** `srx-webview` static rasterizers use `0 B` JS and zero external browser binaries.
* **Concurrency and RSS budgets:** Max `2` active Tier A Chromium sessions/host (`<= 1 GiB` RSS cap each); max `2` active Tier B microVMs/host; idle reap to `0 B` RSS after `120 s`.
* **Disk and takeover TTL:** Ephemeral `0700` Tier A profile capped at `256 MiB` and removed on exit/crash; `HumanTakeoverRequested` expires after `300 s`.
* **Viewport stream caps:** Max `4096×4096` pixels, `64` dirty rects/frame, `30 FPS`, and `32 MiB/s` over `virtio-vsock`.
* **Wire isolation:** Candidate `VIEWPORT_RANGE` (`0x0DA0..=0x0DAF`) and `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`) do not overlap `0x0D90..=0x0D9F`, `0x0DC0..=0x0DCF`, or `0x0E00..=0x0EFF`.
* **License and submodule walls:** Zero `MPL-2.0`, `LGPL`, or `GPL` dependencies and zero Track A dependency on `./mandrh/`.

---

## Strategic Frameworks Crosswalk

| Framework | Canonical Doc | Delta in This Design |
| :--- | :--- | :--- |
| SWOT | [sharbh.md](./sharbh.md) | Adds JS portal workflows without embedding copyleft engines. |
| STRIDE | [landscape.md](./landscape.md) | Closes CDP bypasses, receipt bugs, redirect escapes, and guest egress threats. |
| Competitive / TCO | [business.md](./business.md) | Reuses OS Chromium (`Interop`) and `Mandrh` microVMs only when needed. |
| JTBD & Switch | [sharbh.md](./sharbh.md) | Lets operators handle 2FA/CAPTCHAs cleanly while keeping agents isolated. |
| FMEA | [landscape.md](./landscape.md) | Adds crash cleanup, fail-closed non-Linux refusal, and `300 s` takeover TTL. |
| GTM | [gtm.md](./gtm.md) | Defers browser takeover until `v0.4` after `v0.1.0`–`v0.3` gates. |

---

## Detailed Implementation Plan

### Target Files (`Create` / `Modify`)

1. **`crates/srx-webview/src/profile.rs`** and **`crates/srx-policy/src/gate.rs`** (`Modify`, Phase 0 prerequisite — core guards implemented): Wire `webview_action_digest_v2` to real form/upload bytes and persist consumed approval nonces across restarts.
2. **`adr/0037-browser.md`** (`Create`, [ADR-0037](../adr/0037-browser.md)): Accepted `VIEWPORT_RANGE`, `CapFlags::BROWSER_VIEWPORT_V1`, Tier A allowlist, and `Mandrh` endpoint rules.
3. **`crates/srx-proto/src/version.rs`** (`Modify`): Reserve `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`) and `VIEWPORT_RANGE` (`0x0DA0..=0x0DAF`).
4. **`crates/srx-webview/src/types.rs`** and **`crates/srx-webview/src/cdp.rs`** (`Modify`/`Create`): Implement the takeover state machine, `L4` `--remote-debugging-pipe` mediator, default-deny per-method CDP allowlist, and `SIGKILL`-safe `ConfinedDir` cleanup.
5. **`crates/srx-policy/policies/baseline.cedar`** (`Modify`): Add `inv-19a` (allowlisted Tier A / default Tier B) and `inv-19b` (`TvKiosk` denial).
6. **`./mandrh/`** (`Tantrh/mandrh` repo, separate PR): Implement the `virtio-vsock` dirty-rect viewport server, SSRF-denying guest egress tunnel, and disposable rootfs launcher.
7. **Verify workspace (run each command separately):**
   * Run `cargo xtask arch check --strict`.
   * Run `cargo deny check licenses bans`.
   * Run `cargo test -p srx-policy -p srx-webview`.
   * Run `cargo xtask docs sync`.
   * Run `cargo xtask docs check`.

### Verification Gate Table

| Gate | Required Test Assertions |
| :--- | :--- |
| Receipt Prerequisite | Same-origin and cross-origin `SubmitForm` reject absent/expired/replayed receipts using wall-clock `now_ns`; `v2` digest detects payload/file swap. |
| Tier A Lockdown | Unlisted origin rejected/escalated; `addScriptToEvaluateOnNewDocument`, `setDownloadBehavior`, and `Target.*` rejected; `--remote-debugging-port` and `--no-sandbox` banned; orphan `0700` dir scrubbed after `SIGKILL`. |
| Tier B `Mandrh` | Absent `Mandrh`/KVM fails closed (no silent Tier A downgrade); unattested socket rejected; oversized `virtio-vsock` rect rejected; `TvKiosk` denied by `inv-19b`. |

---

## Track A Implementation Ledger

All `v0.4` Track A deliverables landed on `origin/main` with zero new root crates and zero embedded browser engines:

| Commit | Scope | Key Modules and Tests |
| :--- | :--- | :--- |
| `8d9521400` | Core `ADR-0037` contract | `BROWSER_VIEWPORT_V1` (`1 << 47`), `VIEWPORT_RANGE` (`0x0DA0..=0x0DAF`), `inv-19a`/`inv-19b`, `webview_action_digest_v2`, `0600` nonce custody, `srx-webview/src/cdp.rs`. |
| `8b5643f86`, `d899f3413` | Live daemon and CLI (`srxd`, `srx`) | Live viewport RPCs (`0x0DA0..=0x0DA5`), `srx viewport` CLI (`OrchCommands::Viewport`), and `viewport_daemon_e2e`. |
| `884ae2350` | Tier A CDP pipe (`srx-webview`, `srxd`) | Pure-Rust `--remote-debugging-pipe` `CdpPipeTransport`, `TierACdpChildSession`, `cdp-mock`, `srxd` delegation, `cdp_pipe_e2e`, and 3-process `viewport_daemon_e2e`. |
| `19ce399d5` | Web supervision (`srx-web`) | `0 B JS` `GET /browser` and `POST /browser/*` takeover view and 4-process `browser_takeover_web_e2e`. |

`Tantrh/mandrh` commits `7610d73` and `4145c36` (tracked via `./mandrh`) ship the pure-Rust `Tier B` `virtio-vsock` dirty-rect viewport server (`VSOCK_PORT_VIEWPORT = 9403`), `EXT_TAG_MANDRH_ATTEST` admission, SSRF and vault-domain egress checks, `ViewportRpcRouter` (`0x0DA0..=0x0DA5`), and live `mn viewport-serve`/`viewport-call`/`viewport-check` commands. `srxd` forwards all six `VIEWPORT_RANGE` opcodes over `AF_UNIX` (`crates/srxd/src/mandrh_viewport.rs`), verified by cross-process test `mandrh_tier_b_e2e`. `Tantrh/mandrh` commit `dec4c6f` and `srxd` stream, validate, and zeroize real QOI dirty-rect tiles inside `FramePull` (`0x0DA1`). Track A keeps zero Cargo dependency on `./mandrh/`. Only macOS `bhyve` and Windows WHP `Tier1MicroVm` parity remain open per [ADR-0037](../adr/0037-browser.md).

---

## Research Evidence Base

| Paper | Relation | Domain | Role in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar enforces `inv-19a`/`inv-19b` routing and `TvKiosk` denial rules. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL justifies blocking `Runtime.*`, cross-origin reads, and tainting browser output. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Scoped capabilities define single-use `WebviewApprovalReceipt` `v2` bindings. |
| [`10.1145/3381052.3381315`](https://doi.org/10.1145/3381052.3381315) | `adopt` | [security](../research/security.md) | Firecracker microVMs back Tier B `Mandrh` `Tier1MicroVm` pixel isolation. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Fail-safe defaults justify default-hostile origins, zero cookie transfer, and per-method allowlists. |
| [`W2967772953`](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Provenance rules ground attested `Mandrh` endpoints and pinned SHA-256 OpenAPI 3.1 specs. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Trojan Source drives BiDi and control checks on browser URLs and form previews. |
