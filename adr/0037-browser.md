# ADR-0037: Split-Tier Browser Takeover and Mandrh Viewport Protocol

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9
* **Date:** `2026-12-28`
* **Amends:** [ADR-0033](./0033-mandrh.md), [ADR-0034](./0034-rings.md)
* **Scope:** Split-tier browser execution (`Static` default, opt-in `Tier A` out-of-process Chromium `Interop` with strict per-method CDP allowlist, hostile-default `Tier B` `Mandrh` `Tier1MicroVm` dirty-rect viewport stream), `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`), disjoint `VIEWPORT_RANGE` (`0x0DA0..=0x0DAF`), `Cedar` invariants `inv-19a`/`inv-19b`, `webview_action_digest_v2` payload/file binding, and persistent `0600` consumed-nonce custody in `srx-webview`.
* **Amended by:** [ADR-0057](./0057-html.md)

> **Amendment Notice (`2027-01-01`):** [ADR-0057](./0057-html.md) adds the first-party `Html` class between `Static` and `Tier A`, keeps hostile-origin routing unchanged, and permits optional loopback Kitesurf `Interop` behind the existing CDP allowlist. The historical record body below remains unchanged.

## Context

`IsolatedWebviewEngine` in `srx-webview` uses pure-Rust static rasterizers (`resvg`, `hayro`, `image`, `miniz_oxide`) with zero JavaScript engine. Real enterprise portals sometimes require JavaScript, human 2FA sign-in, or isolated hostile-origin browsing. Linking `MPL-2.0`, `LGPL`, or `GPL` browser engines violates `AGENTS.md` license allowlists, while unfiltered CDP access or shared host cookies break prompt-injection and credential boundaries.

## Decision

1. **Preserve zero-JS static default and license walls:** Keep `srx-webview` static rasterizers as the default runtime. Do not embed Chromium, Gecko, Servo, or WebKit inside Track A crates, and keep zero Track A build or runtime dependency on `./mandrh/`.
2. **Split-tier execution (`Tier A` allowlist, `Tier B` default-hostile):** Classify every unlisted external origin as hostile (`Tier B`). Permit opt-in `Tier A` (out-of-process external Chromium `Interop`) only for normalized origins present in an operator-signed allowlist. Deny vault domains in all tiers. Never transfer cookies between host profiles, `Tier A`, and `Tier B`.
3. **Lock down `Tier A` CDP mediator (`L4`):** Launch external Chromium with `--remote-debugging-pipe` and confined ephemeral `0700` profiles (`256 MiB` cap, symlink rejection, `Drop` cleanup plus orphan sweep). Ban `--remote-debugging-port`, `--no-sandbox`, and `--disable-web-security`. Enforce a default-deny per-method CDP allowlist (`Page.navigate`, `Page.reload`, `Page.captureScreenshot`, `Accessibility.getFullAXTree`, `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, `Emulation.setDeviceMetricsOverride`) and reject script injection, download overrides, `Target.*`, `Runtime.*`, `Network.*`, and `Storage.*`.
4. **Fail-closed `Tier B` `Mandrh` viewport contract:** Require `CapFlags::MANDRH_HOST_V1` (`1 << 37`), `CapFlags::BROWSER_VIEWPORT_V1` (`1 << 47`), verified `EXT_TAG_MANDRH_ATTEST` (`0x0007`), and live `Mandrh` availability. Never downgrade silently to `Tier A` when `Mandrh` or KVM is absent. Bound dirty-rect frames to `4096×4096`, `64` rects per frame, `30 FPS`, and `32 MiB/s`.
5. **Takeover state machine and `Cedar` `inv-19a`/`inv-19b`:** Track `AgentActive`, `HumanTakeoverRequested` (`300 s` TTL), `HumanTakeoverActive`, and `Closed` with `120 s` idle reap (`max 2` active sessions per tier per host). Add sidecar `BrowserTakeoverPolicyContext` (leaving `PolicyContext` unchanged), `inv-19a-browser-tier-a-allowlist`, and `inv-19b-browser-kiosk-deny` (blocking `TvKiosk` and `KioskViewer`).
6. **Receipt `v2` binding and persistent nonce custody:** Bind optional `form_payload_sha256` and `file_sha256` via `webview_action_digest_v2` in `IsolatedWebviewEngine::verify_action_approval`. Support optional `0600` `O_NOFOLLOW` persistent consumed-nonce custody so replays fail closed across restarts.
7. **Disjoint wire allocations:** Allocate `CapFlags::BROWSER_VIEWPORT_V1 = 1 << 47` (after `TEAM_SPACES_V1 = 1 << 46`) and `VIEWPORT_RANGE = 0x0DA0..=0x0DAF` (`CMD_VIEWPORT_SESSION_OPEN`..=`CMD_VIEWPORT_SESSION_CLOSE`), strictly between `MANDRH_RANGE` (`0x0D90..=0x0D9F`) and `TEAM_SPACES_RANGE` (`0x0DC0..=0x0DCF`). Advance `design/frontier.md` draft `B1+B4` ADR staging from `ADR-0037` to `ADR-0038`.

## Consequences

### Positive

* Keeps `srx-webview` zero-JS by default and free of copyleft browser engines.
* Prevents silent downgrades from `Tier B` to `Tier A`, CDP escape vectors, and `v2` payload/file swaps.
* Replays of single-use `WebviewApprovalReceipt` nonces fail closed across restarts.

### Negative

* Non-Linux hosts without a remote attested `Mandrh` endpoint refuse `Tier B` origins until `bhyve`/WHP parity lands.
* `Tier A` requires operators to maintain an explicit origin allowlist and pinned Chromium binary.

## Alternatives Considered

* **Embed Gecko, Servo, or WebKit inside Track A crates:** Rejected because `MPL-2.0`/`LGPL` linkage violates `AGENTS.md` license walls.
* **Expose raw CDP WebSockets or `--remote-debugging-port`:** Rejected because it permits local port pivoting and unfiltered `Runtime.*` script execution.
* **Fallback silently from `Tier B` to `Tier A` on macOS/Windows:** Rejected because it weakens origin containment without operator consent.

## Exit Trigger

`Tantrh/mandrh` commits `7610d73` and `4145c36` satisfied the first trigger. They ship the pure-Rust `virtio-vsock` dirty-rect viewport server, `EXT_TAG_MANDRH_ATTEST` admission gate, SSRF-denying egress filter, and live `mn viewport-serve`/`mn viewport-call` `AF_UNIX` commands. `srxd` now forwards `Tier B` calls over `AF_UNIX` with zero Cargo dependency on `./mandrh/`.

Revisit this ADR again when:

* macOS `bhyve` or Windows WHP reaches `Tier1MicroVm` parity with Linux Firecracker.

## Implementation Status

Track A is complete on `origin/main` across five commits: `8d9521400` (core `ADR-0037` contract, `inv-19a`/`inv-19b`, `v2` receipt custody, and `cdp.rs`), `8b5643f86` (live `srxd` viewport RPCs `0x0DA0..=0x0DA5`), `884ae2350` (live Tier A `--remote-debugging-pipe` CDP transport and `srxd` delegation), `19ce399d5` (`0 B JS` `GET /browser` and `POST /browser/*`), and `d899f3413` (`OrchCommands::Viewport` `clap` fix). `Tantrh/mandrh` commits `7610d73` and `4145c36` landed the pure-Rust `Tier B` `virtio-vsock` viewport server (`mn-abi` `ViewportRpcOp` `0x0DA0..=0x0DA5`, `mn-vmm::viewport_vsock`, `mn-cli` `ViewportRpcRouter`, and `mn viewport-serve`/`viewport-call`/`viewport-check`). `srxd` forwards all six `VIEWPORT_RANGE` opcodes over `AF_UNIX` (`mandrh_viewport.rs`) with verified `mandrh_tier_b_e2e` cross-process tests. `Tantrh/mandrh` commit `dec4c6f` and `srxd` also stream, validate, and zeroize real QOI dirty-rect tiles inside `FramePull` (`0x0DA1`). Track A keeps zero Cargo dependency on `./mandrh/`. Non-Linux `Tier1MicroVm` parity remains open.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar enforces `inv-19a`/`inv-19b` routing and `TvKiosk` denial rules. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL justifies blocking `Runtime.*`, cross-origin reads, and tainting browser output. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Scoped capabilities define single-use `WebviewApprovalReceipt` `v2` bindings. |
| [`10.1145/3381052.3381315`](https://doi.org/10.1145/3381052.3381315) | `adopt` | [security](../research/security.md) | Firecracker microVMs back `Tier B` `Mandrh` `Tier1MicroVm` pixel isolation. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Fail-safe defaults justify default-hostile origins, zero cookie transfer, and per-method allowlists. |
| [`W2967772953`](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Provenance rules ground attested `Mandrh` endpoints and pinned OpenAPI 3.1 specs. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | Trojan Source drives BiDi and control checks on browser URLs and form previews. |

## Cross-References

* [Split-Tier Browser Takeover Design (`v0.4`)](../design/browser.md)
* [Team Spaces Design (`v0.3`)](../design/spaces.md)
* [Frontier Brief](../design/frontier.md)
* [ADR Index](./README.md)
* [ADR-0033](./0033-mandrh.md) | [ADR-0034](./0034-rings.md) | [ADR-0036](./0036-spaces.md)
