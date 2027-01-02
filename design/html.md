# First-Party Agent HTML Engine

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Split-Tier Browser](./browser.md) | [Apps Engines](./apps.md) | [Kitesurf Dossier](../dossiers/kitesurf/README.md) | [ADR-0037](../adr/0037-browser.md) | [ADR-0057](../adr/0057-html.md) | [ADR-0056](../adr/0056-apps.md) | [ADR-0001](../adr/0001-ui.md) | [P-01](../principles/cleanroom.md) | [surfaces.md](../specs/surfaces.md)

---

## Overview

This accepted design adds a first-party agent HTML engine inside `srx-webview`. The engine parses HTML, applies a CSS subset, lays out boxes, optionally runs JavaScript, and emits screenshots, text extracts, and `@eN` handles. It keeps the static rasterizer default. It keeps Tier A Chromium `Interop` and Tier B `Mandrh` viewports from [browser.md](./browser.md) and [ADR-0037](../adr/0037-browser.md).

[Kitesurf](../dossiers/kitesurf/README.md) shows that agents need structure, screenshots, and extracts more than a full human browser. Sharbh studies that public design. Sharbh does not wrap Kitesurf, Workers, `workerd`, Blitz, or Stylo as the primary runtime.

Three decisions anchor this design:

* **Keep the `44`-crate cap:** Implement the engine as modules inside `srx-webview`. Add zero workspace crates. Place parse and layout in Layer 0 `browser_core`. Keep fetch, Cedar, and JavaScript in Layer 1 `worker` per [ADR-0056](../adr/0056-apps.md).
* **License-clean Foundation set:** Allow `html5ever`, `taffy` without the `parse` feature, `parley` at or below Track A MSRV, `boa_engine`, and `krilla` only after `deny.toml` audit. Ban `Stylo`, `cssparser`, `lightningcss`, `Blitz`, Servo, Gecko, and WebKit.
* **New middle execution class:** Insert `Html` between `Static` and `Tier A`. Keep default-hostile origin routing for unverified sites.

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `Html` | First-party `srx-webview` execution class that parses HTML and CSS without Chromium. |
| `Static` | Current zero-JS rasterizer class (`resvg`, `hayro`, `image`, `miniz_oxide`). |
| `Tier A` | Opt-in out-of-process Chromium `Interop` for operator-allowlisted origins. |
| `Tier B` | Hostile-origin isolation inside `Mandrh` `Tier1MicroVm`. |
| `Kitesurf` | Cloudflare experimental agent browser. Verdict: `Interop`. |
| `SandboxOutbound` | Kitesurf name for its single network worker. Sharbh maps this role to `srx-proxy`. |
| `WebMCP` | Page tool surface on `document.modelContext`. Treat payloads as untrusted. |
| `Foundation` | Permissive crate reused behind a first-party trait. |
| `Interop` | Optional external target that is not the primary runtime. |

---

## The Problem

`IsolatedWebviewEngine` stores seeded `@eN` frames, profiles, receipts, and SSRF checks. It does not parse live HTML. Agents that need a real page today jump to Tier A Chromium or Tier B pixels.

That jump has three costs:

1. Chromium RSS and binary pinning raise laptop TCO.
2. Tier B needs Linux KVM and attested `Mandrh`. macOS and Windows hosts still refuse local Tier B.
3. Compatible article, docs, and dashboard pages often need only HTML, CSS, and modest JavaScript.

Kitesurf proves a lighter agent engine can serve those pages. Its production path needs Cloudflare Dynamic Workers. Its CSS path uses `MPL-2.0` Stylo. Its local path uses `workerd`, which upstream states is not a hardened sandbox. Track A cannot inherit those walls.

---

## Goals

* Parse fetched HTML into a bounded DOM inside `srx-webview`.
* Apply a CSS subset and compute box layout without `MPL-2.0` crates.
* Emit `@eN` handles, text extracts, and PNG screenshots from the laid-out tree.
* Add optional `boa_engine` JavaScript behind a Cedar capability. Keep JavaScript off by default.
* Route every fetch through `srx-proxy` or `PreviewProxy`. Keep one outbound path.
* Degrade faults to a blank frame or a missing element. Keep the session alive.
* Add first-party quick actions: screenshot, text extract, and PDF of the laid-out page.
* Discover `WebMCP` tools. Tag schemas `TrustRank::UntrustedExternal`. Block mutating calls without receipts.
* Keep idle `srx-webview` at `0 MiB`. Keep `srxd` under `50 MiB`.
* Offer optional loopback Kitesurf `Interop` behind the existing L4 CDP mediator.

## Non-Goals

* Do not embed Chromium, Gecko, Servo, WebKit, Blitz, Stylo, Kitesurf, or `workerd` in Track A.
* Do not expose a CDP WebSocket from `srxd`.
* Do not add a `45`th workspace crate.
* Do not copy Kitesurf source, DOM shims, or Worker schemas.
* Do not play video, render WebGL, or solve bot challenges.
* Do not inherit host cookies, password vaults, or extensions.
* Do not enable private-network fetches for public pages.
* Do not claim pixel-perfect Chromium parity.

---

## Critical User Journeys

### `HTML-CUJ-1`: Article Extract Without Chromium

* **Given:** An operator enables `Html` for one origin. The page is a docs article with CSS and no required JavaScript.
* **When:** The agent requests a text extract and a screenshot.
* **Then:** `srx-webview` fetches through `srx-proxy`, lays out the page, and returns bounded text plus a PNG. Chromium stays idle.

### `HTML-CUJ-2`: JavaScript Page Escalation

* **Given:** `Html` loads a page whose scripts mutate the DOM.
* **When:** Policy grants the JavaScript capability for that origin.
* **Then:** `boa_engine` runs inside the `srx-webview` process jail. Faults drop the script and keep the last good frame. If layout still fails, policy escalates to Tier A or Tier B.

### `HTML-CUJ-3`: Hostile Origin Stays Off Html

* **Given:** The origin is absent from the operator allowlist.
* **When:** The agent navigates.
* **Then:** Policy refuses `Html` and `Tier A`. Linux hosts with attested `Mandrh` use Tier B. Other hosts fail closed.

### `HTML-CUJ-4`: Optional Kitesurf Interop

* **Given:** An operator starts a loopback Kitesurf engine and signs an allowlist entry.
* **When:** A compatible page needs CDP methods that `Html` does not implement.
* **Then:** The L4 mediator attaches with the existing default-deny method list. Unauthenticated public Kitesurf ports stay refused.

---

## Technical Plan

```mermaid
flowchart TD
    Agent["Agent Turn"] --> Policy["srxd Cedar Gate"]
    Policy -->|"Default"| Static["Static Rasterizers"]
    Policy -->|"Allowlisted Html"| Html["srx-webview Html Engine"]
    Policy -->|"Allowlisted JS portal"| TierA["Tier A Chromium Interop"]
    Policy -->|"Hostile origin"| TierB["Tier B Mandrh Pixels"]
    Policy -->|"Optional Interop"| Kite["Loopback Kitesurf CDP"]
    Html --> Proxy["srx-proxy Egress"]
    Html --> Refs["@eN Snapshot"]
    Html --> Shot["PNG or PDF"]
```

### 1. Module Split Inside `srx-webview`

Keep all new code in `crates/srx-webview/`. Follow the [apps.md](./apps.md) Layer 0 and Layer 1 split. Layer 0 `browser_core` stays `wasm32`-clean with zero `srx-*` dependencies. Layer 1 `worker` owns process jail, `EgressGuard`, and Cedar. Suggested modules:

| Module | Role |
| :--- | :--- |
| `html.rs` | `html5ever` parse, byte caps, and DOM bounds. |
| `css.rs` | First-party CSS subset tokenizer. No `cssparser`. |
| `layout.rs` | `taffy` tree without the `parse` feature. |
| `text.rs` | `parley` shaping if MSRV allows; else keep the ASCII SFNT fallback. |
| `script.rs` | Optional `boa_engine` host with time and heap caps. |
| `paint.rs` | Scene to PNG through existing `image` and `miniz_oxide`. |
| `quick.rs` | Screenshot, extract, and `krilla` PDF actions. |
| `webmcp.rs` | Read-only discovery of page tools. |

Wrap each Foundation crate behind a first-party trait. Public `srx-proto` types stay crate-free.

### 2. Fetch and Isolation

* Fetch the main document and subresources only through `srx-proxy`.
* Pin resolved IPs. Recheck redirects. Block RFC1918, loopback, and metadata ranges.
* Keep cookies inside `BrowserProfileId` storage. Never copy cookies across Static, Html, Tier A, and Tier B.
* Cap document bytes, DOM nodes, CSS rules, script time, and screenshot pixels.
* Run JavaScript only after Cedar grants `HtmlScript`. Default stays HTML and CSS.

Kitesurf uses a Dynamic Worker per page. Sharbh maps that lesson onto the existing lazy `srx-webview` process, `srx-sandbox`, and optional WASI later. Track A does not gain a Workers runtime.

### 3. Agent Outputs

| Output | Bound | Trust |
| :--- | :--- | :--- |
| `@eN` snapshot | Existing `max_tokens` and `frame_epoch` | `UntrustedExternal` |
| Text extract | Cap UTF-8 bytes | `UntrustedExternal` |
| PNG screenshot | Viewport `1..=4096`; inline preview `32 KiB` where surfaces require it | `UntrustedExternal` |
| PDF | Page and byte caps | `UntrustedExternal` |
| WebMCP tool list | Schema size cap | `UntrustedExternal` |

`SubmitForm` and `FileUpload` still require `WebviewApprovalReceipt` v2.

### 4. Compatibility Gates

* Add a WPT subset for HTML, CSS, DOM, and selection. Record pass, fail, and skip counts.
* Add a small real-URL corpus for visual and extract diffs against Chromium. Store receipts, not third-party PDFs.
* Publish Sharbh numbers only after local measurement. Until then mark RSS and latency `Unmeasured`.

Cloudflare reported Kitesurf screenshot memory `57.8 MiB` versus Chromium `271.0 MiB` on `2026-08-06`. Sharbh must beat the Chromium Tier A path on CPU and RSS for the same corpus before `Html` becomes a recommended default for allowlisted origins.

### 5. Six-Surface Matrix

| Surface | Html Behavior |
| :--- | :--- |
| CLI | `srx browser extract`, `screenshot`, and `pdf` on allowlisted origins. |
| TUI | Text extract and optional Kitty or ANSI preview. |
| Desktop GUI | Laid-out preview plus `@eN` tree in the browser sheet. |
| Web | `0 B JS` static extract and screenshot routes. No live takeover. |
| Mobile / Tablet | Read-only extract and screenshot. Receipts stay on device chrome. |
| TV Kiosk | Deny interactive Html. Read-only status only. `inv-19b` stays in force. |

---

## Alternatives Considered

### Wrap Kitesurf as the Primary Engine

* **Pros:** Fast CDP compatibility and a public WPT dashboard.
* **Cons:** Workers lock-in, local `workerd` sandbox gap, no auth, Docker idle RSS about `350 MiB`, and Stylo `MPL-2.0`.
* **Decision:** Keep Kitesurf as optional `Interop` only.

### Link Blitz and Stylo as Foundation

* **Pros:** Browser-grade CSS and an existing modular engine.
* **Cons:** `blitz-dom` depends on Stylo. Stylo is `MPL-2.0`. `P-01` bans MPL linkage in Track A.
* **Decision:** Reject. Study public layout ideas only.

### Stay on Static Plus Chromium Only

* **Pros:** Zero new parser work. ADR-0037 already landed.
* **Cons:** Compatible pages still pay Chromium RSS. macOS and Windows lack local Tier B.
* **Decision:** Keep Static as default. Add Html as the middle class.

### Link `cssparser` or `lightningcss`

* **Pros:** Mature CSS syntax coverage.
* **Cons:** Both crates are `MPL-2.0`.
* **Decision:** Write a first-party CSS subset. Revisit only if a permissive parser appears.

---

## Risks and Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| CSS subset misses common pages | Wrong screenshot or extract | WPT subset plus URL corpus; escalate to Tier A or Tier B. |
| `boa_engine` heap or time runaway | `srx-webview` stall | Heap, instruction, and wall-clock caps; kill script, keep session. |
| `parley` MSRV above `1.92.0` | Track A toolchain break | Pin an older `parley` or keep ASCII fallback until an MSRV ADR. |
| `taffy` `parse` feature pulls `cssparser` | MPL enters the lockfile | Disable default parse features; `cargo deny` gate. |
| WebMCP prompt injection | Agent calls hostile tools | Taint schemas; Cedar deny mutating calls without receipts. |
| Html used on hostile origins | Untrusted JS on host process | Default-hostile routing; Html only on signed allowlists. |
| Extra Foundation crates bloat idle RSS | Miss `<50 MiB` `srxd` | Keep Html inside lazy `srx-webview`; `0 MiB` idle. |

---

## Non-Functional Requirements

* Default class remains `Static`.
* `Html` sessions: max `2` per host; idle reap `120 s`.
* Viewport: `1..=4096` px, matching current browser RPC bounds.
* Document cap: `8 MiB` HTML. DOM node cap: `50,000`.
* Script cap: `250 ms` CPU and `32 MiB` heap per navigation unless policy raises the grant.
* Screenshot cap: `4096×4096` pixels.
* License wall: zero `MPL-2.0`, `LGPL`, or `GPL` crates in the Html graph.
* Crate wall: `44` workspace members. Zero Track A dependency on `./mandrh/`.
* Fail closed on `AirgapLocal` for non-loopback fetches.

---

## Strategic Frameworks Crosswalk

| Framework | Canonical Doc | Delta in This Design |
| :--- | :--- | :--- |
| SWOT | [sharbh.md](./sharbh.md) | Adds a license-clean middle engine between Static and Chromium. |
| STRIDE | [landscape.md](./landscape.md) | Treats Html outputs as untrusted; keeps one egress path. |
| Competitive / TCO | [business.md](./business.md) | Avoids Chromium RSS on compatible pages; keeps Kitesurf optional. |
| JTBD & Switch | [sharbh.md](./sharbh.md) | Lets agents extract docs pages without a browser binary. |
| FMEA | [landscape.md](./landscape.md) | Adds script runaway, CSS miss, and hostile-origin misuse rows. |
| GTM | [gtm.md](./gtm.md) | Positions first-party Html against Workers-hosted agent browsers. |

### SWOT

| Quadrant | Assessment |
| :--- | :--- |
| **Strengths** | Existing `srx-webview` process wall, Cedar, receipts, and `srx-proxy`. |
| **Weaknesses** | CSS subset and Boa conformance will trail Chromium and Kitesurf at first. |
| **Opportunities** | Cut Tier A use on docs and article pages. Offer CLI extract without Docker. |
| **Threats** | Incomplete layout, script escapes inside the webview jail, and MPL crate creep. |

### STRIDE

| Category | Vector | Control |
| :--- | :--- | :--- |
| Spoofing | Fake login HTML | Trusted chrome origin display; human takeover for credentials. |
| Tampering | Script mutates DOM after snapshot | Advance `frame_epoch`; reject stale `@eN`. |
| Repudiation | Extract without URL hash | Audit URL, profile, and content digest. |
| Information Disclosure | SSRF or cookie leak | `srx-proxy` deny lists; profile isolation. |
| Denial of Service | Huge DOM or script loop | Byte, node, time, and heap caps. |
| Elevation of Privilege | JS reaches host files | Jail `srx-webview`; no ambient filesystem. |

### FMEA

| Failure | Severity | Likelihood | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- |
| CSS miss on allowlisted page | Medium | High | Visual diff | Escalate tier; record miss. |
| Boa infinite loop | High | Medium | Watchdog | Kill script; keep last frame. |
| MPL crate enters lockfile | High | Medium | `cargo deny` | Fail CI; drop crate. |
| Html enabled on hostile origin | High | Low | Cedar `inv-19a` analogue | Refuse; route Tier B or fail closed. |

### JTBD

Agents and QA engineers need cheap screenshots and text from compatible pages. Security operators need those pages off Chromium when policy allows, and off the host when policy denies.

### GTM

Sharbh sells local ADE containment. A first-party Html engine supports air-gap and laptop TCO. Kitesurf remains a Cloudflare-hosted option, not a Sharbh runtime.

---

## Detailed Implementation Plan

[ADR-0057](../adr/0057-html.md) accepts this design and amends [ADR-0037](../adr/0037-browser.md). Ship CSS-only extract before optional JavaScript.

### Target Files

1. **`crates/srx-webview` Layer 0 `browser_core` modules** (`Create`): Parse, CSS subset, layout, paint, and `@eN` snapshot. Keep `#![forbid(unsafe_code)]` and zero `srx-*` imports.
2. **`crates/srx-webview` Layer 1 `worker` modules** (`Create`): Fetch through `EgressGuard`, optional `boa_engine`, quick actions, and WebMCP read path.
3. **`crates/srx-webview/src/cdp.rs`** (`Modify`): Add `BrowserExecutionTier::Html`. Keep Static default.
4. **`crates/srx-webview/Cargo.toml`** (`Modify`): Add audited Foundation crates with default features off. Gate JavaScript behind the `worker` feature.
5. **`deny.toml`** (`Modify`): Ban `stylo`, `cssparser`, `lightningcss`, and `blitz*` if they appear.
6. **`crates/srx-policy/policies/baseline.cedar`** (`Modify`): Allow Html only on signed origin grants. Keep vault deny.
7. **`specs/surfaces.md`** (`Modify`): Record Html class, bounds, and verification rows.
8. **`dossiers/kitesurf/README.md`**: Keep verdict `Interop`.

### Verification Gates

| Gate | Assertion |
| :--- | :--- |
| License | `cargo deny check licenses bans` stays green. `taffy` lockfile has no `cssparser`. |
| Idle | `srx-webview` stays lazy. `srxd` idle RSS stays under `50 MiB`. |
| SSRF | Html fetch of `169.254.169.254` or `127.0.0.1` fails closed. |
| Taint | Extracts and WebMCP schemas carry `UntrustedExternal`. |
| Receipts | Form submit still needs `WebviewApprovalReceipt` v2. |
| Escalation | Unlisted origin never enters Html. |
| Interop | Kitesurf attach uses loopback, auth, and the existing CDP allowlist. |

### Resolved Questions

1. If no `parley` release meets MSRV `1.92.0`, keep the ASCII SFNT fallback.
2. Html JavaScript waits until CSS-only extract ships.
3. Optional Kitesurf `Interop` reuses the ADR-0037 L4 CDP mediator. [ADR-0057](../adr/0057-html.md) records the loopback and authentication rules.

---

## Research Evidence Base

| Paper | Relation | Domain | Role |
| :--- | :--- | :--- | :--- |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL taint rules for browser output. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Single-use capability receipts. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Fail-safe defaults for origin routing. |

Public Kitesurf claims stay upstream evidence. They are not Sharbh measurements.

---

## Cross-References

* [Kitesurf Dossier](../dossiers/kitesurf/README.md)
* [Split-Tier Browser](./browser.md)
* [ADR-0037](../adr/0037-browser.md)
* [ADR-0057](../adr/0057-html.md)
* [Apps Engines](./apps.md)
* [ADR-0056](../adr/0056-apps.md)
* [Steel Browser](../dossiers/steel-browser/README.md)
* [anomalyco/browse](../dossiers/browse/README.md)
* [surfaces.md](../specs/surfaces.md)
