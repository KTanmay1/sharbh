# Kitesurf (`cloudflare/kitesurf`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Draft
* **Standard:** ASD-STE100 Issue 9
* **Category:** Section 8C. Memory, QA/Browser, SRE & Evaluation Harnesses
* **Source / Distribution:** [cloudflare/kitesurf](https://github.com/cloudflare/kitesurf) | [kitesurf.dev](https://kitesurf.dev/)
* **Access & License:** Open-source, **`Apache-2.0`**. Bundled Stylo crates stay **`MPL-2.0`**.
* **Language / Stack:** TypeScript engine on Cloudflare Workers or `workerd`; Rust/Wasm core (`Blitz`, `Stylo`, `Boa`, Linebender, `Krilla`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Kitesurf** (`cloudflare/kitesurf`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `cloudflare/kitesurf` | SPDX `Apache-2.0` | tag `2026.12.7` | stars `3,390` | pushed `2027-01-01` | verified `2027-01-01` (`github-api`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | `kitesurf` terminal client renders pages with Kitty graphics or ANSI text. |
| **TUI** | Partial | The CLI client is a terminal browser. It is not a persistent dashboard. |
| **Desktop GUI** | Indirect | Chrome DevTools frontend inspects a local or deployed engine. |
| **IDE** | Partial | Agents attach through CDP clients such as Puppeteer, Playwright, and `chrome-devtools-mcp`. |
| **Web** | Full | Public playground at `https://kitesurf.dev/` and Browser Run endpoints. |
| **Mobile** | None | No native mobile shell. |
| **Tablet** | None | No tablet shell. |
| **TV** | None | No TV shell. |

### Hidden Flags, Environment Variables, and Wrappers

* **`KITESURF_PORT`:** Selects the local listen port. Default is `8787`.
* **`KITESURF_NATIVE_EVAL`:** Docker image default `1` runs `eval` on V8. Empty value uses `Boa`, as on Cloudflare.
* **`KITESURF_ALLOW_PRIVATE_NETWORK=1`:** Lets public pages reach loopback and private addresses. Default blocks these requests.
* **`SSL_CERT_FILE`:** Selects the CA bundle behind a proxy that inspects TLS.
* **`MINIFLARE_WORKERD_V8_FLAGS=--no-flush-liftoff-code`:** Keeps Wasm compile cache across page isolates.
* **Docker `--build-arg DEVTOOLS=0`:** Omits the bundled Chrome DevTools frontend.
* **Browser Run query `browser=kitesurf`:** Selects Kitesurf on managed Cloudflare CDP and Quick Action endpoints.

---

## Core Concepts and Technical Mechanisms

Kitesurf is an experimental agent browser. It parses HTML, applies CSS, runs page JavaScript, and paints screenshots without Chromium. The engine speaks a CDP subset so existing clients can connect.

* **Engine:** Owns CDP WebSocket and HTTP APIs. It is the only public component. It stores session state.
* **PageScript:** Runs each page or out-of-process iframe in a Dynamic Worker isolate.
* **PageRenderer:** Rasterizes a recorded scene into PNG, JPEG, or PDF. The renderer holds no durable page state.
* **SandboxOutbound:** Is the only network path. It enforces CORS, cookie jars, and policy `403` responses.
* **Rust/Wasm core:** Uses `Blitz` for HTML, DOM, layout, and paint; `Stylo` for CSS; `Boa` for `eval`; Linebender libraries for text and 2D graphics; `Krilla` for PDF.
* **Isolation model:** Each page load starts from a clean isolate. Failures degrade to a blank frame or a missing element.
* **Agent trade-off:** Cloudflare states that agents need structure, screenshots, and HTML extraction more than pixel-perfect 60 FPS paint.
* **CDP attach:** Clients connect to `ws://127.0.0.1:8787/devtools/browser`. HTTP discovery uses `/json/version` and `/health`.
* **Local eval split:** Docker sets `KITESURF_NATIVE_EVAL=1` so `eval` runs on V8. Cloudflare runs `eval` on `Boa`.
* **Wasm cache flag:** `MINIFLARE_WORKERD_V8_FLAGS=--no-flush-liftoff-code` keeps compiled Wasm across page isolates.
* **WebMCP:** The `2026-12-18` WPT folder `webmcp/` reports `140` of `159` enrolled subtests (`88.1%`).
* **Quick actions:** Agents request screenshots, HTML extracts, and PDF output without a Chromium process.

```mermaid
flowchart LR
    Client["CDP Client"] --> Engine["Engine Worker"]
    Engine --> Out["SandboxOutbound"]
    Engine --> Script["PageScript Isolate"]
    Engine --> Render["PageRenderer"]
    Script --> Out
    Script --> Core["Rust Wasm Core"]
    Render --> Core
    Out --> Origin["Remote Origin"]
```

---

## Release Notes and Feature Evolution

* **`2026-08-06`:** Cloudflare announced Kitesurf as a Workers browser for agents.
* **`2026-08`:** Browser Run added `browser=kitesurf` on CDP and Quick Action endpoints.
* **`2026-09`:** Cloudflare announced WebMCP support, new APIs, and compatibility work.
* **`2026-09-30`:** The public GitHub repository was created.
* **`2026-11-13`:** Cloudflare open-sourced Kitesurf under `Apache-2.0`.
* **`2026.12.6` (`2026-12-15`):** Tag fixed image-submitter form entries in `dom-shim`.
* **`2026.12.7` (`2026-12-17`):** Tag added a pinned Test262 run for `Boa` regressions.
* **GitHub Releases page:** Shows no formal GitHub Release objects. Dated tags publish Docker images to `ghcr.io/cloudflare/kitesurf`.

---

## Application Settings, Keybindings, and Configuration Schema

| Control | Scope | Default / Behavior | Sharbh Mapping |
| :--- | :--- | :--- | :--- |
| `pnpm run dev` | Local engine | Listens on `http://127.0.0.1:8787` | Optional local `Interop` only |
| `GET /health` | HTTP | Reports engine readiness | Probe before CDP attach |
| `ws://127.0.0.1:8787/devtools/browser` | CDP | Puppeteer and Playwright attach | Default-deny CDP allowlist |
| `GET /json/version` | HTTP | Browser discovery | Loopback only |
| `KITESURF_ALLOW_PRIVATE_NETWORK` | Network | `0` blocks private fetches | Keep deny; never copy the opt-in |
| Cloudflare Access headers | Deployed Worker | Service token for CDP clients | Operator gateway, not `srxd` |
| `kitesurf -m ansi` | CLI | Terminal render mode | Optional `srx-tui` preview later |

Trust scope: a local Kitesurf process has no authentication. Do not publish its port.

---

## Developer Workflow Analysis

1. **Start the engine:** Operator runs `pnpm run dev` or the Docker image on loopback.
2. **Attach a client:** Agent or Puppeteer connects to `/devtools/browser`.
3. **Navigate and extract:** Client opens a URL, reads DOM or AX data, and captures a screenshot or PDF.
4. **Inspect:** Operator opens the landing page and Chrome DevTools on the same origin.
5. **Deploy:** Operator deploys to Workers Paid Dynamic Workers and places Access in front.
6. **Attention switch:** Local Docker needs Bazel, Node.js, and pnpm for source builds. Prebuilt images start in under one second per upstream README.
7. **Recovery path:** A crashed page isolate is disposable. The Engine can start a new isolate for the next navigation.

---

## Empirical Metrics and Benchmarks

Cloudflare published these medians from five Browser Run quick-action runs on a 14-URL corpus (`2026-08-06`). Sharbh has not remeasured them. Mark them `Unmeasured` inside the Sharbh harness.

| Metric | Kitesurf (Cloudflare) | Chromium warm pool (Cloudflare) | Sharbh harness |
| :--- | :--- | :--- | :--- |
| CPU screenshot | `380 ms` | `1,173 ms` | `Unmeasured` |
| CPU HTML extraction | `229 ms` | `877 ms` | `Unmeasured` |
| Memory screenshot | `57.8 MiB` | `271.0 MiB` | `Unmeasured` |
| Memory HTML extraction | `39.4 MiB` | `273.7 MiB` | `Unmeasured` |
| Wall time screenshot | `1,148 ms` | `637 ms` | `Unmeasured` |
| Wall time HTML extraction | `820 ms` | `472 ms` | `Unmeasured` |

* **Docker idle RSS:** README states about `350 MiB` idle and about `550 MiB` after pages. Sharbh harness: `Unmeasured`.
* **WPT run `2026-12-18`:** `https://kitesurf.dev/wpt` reports `1,814,440` of `1,866,051` enrolled subtests (`97.2%`) and `10,532` of `12,832` test files (`82.1%`). The same page lists `60,259` skipped files. Pass rate on the full corpus is therefore lower than the enrolled rate.
* **WPT gate `2026-12-18`:** `https://kitesurf.dev/wpt/latest.md` reports `12,861` of `12,863` tests that match expectations, with `2` unexpected failures.
* **Launch WPT claim:** The `2026-08-06` post cited about `215,000` passing tests. Later public pages use larger enrolled sets. Treat all WPT figures as upstream claims.

---

## Security Posture, CVEs, and User Pain Points

* **No engine authentication:** SECURITY.md states that the engine has no authentication or rate limit. An embedder must supply `EngineHost.admit` or a gateway.
* **`workerd` is not a hardened sandbox:** README and SECURITY.md warn against untrusted sites on local `wrangler dev`, Docker, or self-hosted `workerd`.
* **Public Worker URL:** A deployed `workers.dev` URL is public by default. Operators must enable Cloudflare Access.
* **Private-network opt-in:** `KITESURF_ALLOW_PRIVATE_NETWORK=1` weakens SSRF defense.
* **CVEs:** No NVD CVE identifier specific to `cloudflare/kitesurf` was verified on `2027-01-01`. Track GitHub Security Advisories and Cloudflare disclosure channels.
* **Pain points:** Incomplete CDP coverage; no video; no WebGL; no bot-challenge TLS fingerprints; paid Dynamic Workers for production isolation; Node/Bazel source-build burden.

---

## Architectural Trade-offs and Limitations

* **Workers lock-in:** Production isolation depends on Cloudflare Dynamic Workers.
* **Runtime-on-runtime `eval`:** Cloudflare uses `Boa` inside Wasm because Workers still restrict native `eval`.
* **License split:** Kitesurf core is `Apache-2.0`. `Stylo` remains `MPL-2.0`. Track A cannot link that graph.
* **Compatibility gap:** Upstream states that video, WebGL, bot-challenge TLS fingerprints, and long authenticated sessions still need Chromium Browser Run.
* **Human browser features:** Tabs, extensions, and sync stay out of scope by design.
* **CDP subset:** Chrome DevTools and Puppeteer work for a subset of methods. Some panels still fail.

---

## SWOT Analysis

| Quadrant | Evidence-Backed Assessment |
| :--- | :--- |
| **Strengths** | `Apache-2.0` engine; CDP client reuse; Cloudflare-reported `3.1x` to `7.0x` CPU and memory wins versus Chromium on screenshot and HTML extraction; WPT dashboard; WebMCP folder coverage at `88.1%` enrolled subtests on `2026-12-18`. |
| **Weaknesses** | Experimental proof of concept; no auth; local `workerd` is not a hardened sandbox; Docker idle RSS about `350 MiB`; production isolation needs Workers Paid; `Stylo` `MPL-2.0`. |
| **Opportunities** | Study agent-first isolation, single outbound fetch, screenshot/HTML/PDF quick actions, and WPT gates for a first-party Sharbh engine. Keep Kitesurf as optional `Interop`. |
| **Threats** | Unauthenticated CDP; SSRF if private-network opt-in is enabled; prompt injection through DOM, console, or WebMCP payloads; Cloudflare account lock-in. |

### Strategic Takeaways

* **SO:** Treat Kitesurf as optional CDP `Interop` for compatible pages. Copy no Kitesurf source into Track A.
* **WO:** Place `Cedar`, `srx-proxy`, and receipts in front of any local Kitesurf endpoint.
* **ST:** Keep `srxd` free of Workers, `workerd`, and unauthenticated CDP sockets.
* **WT:** Refuse Stylo, Blitz, and Kitesurf as Track A runtime dependencies.

---

## Competitive Positioning and TCO

| Dimension | Kitesurf `2026.12.7` | Steel Browser | Chromium Browser Run | Sharbh `srx-webview` today |
| :--- | :--- | :--- | :--- | :--- |
| **License** | `Apache-2.0` plus `MPL-2.0` Stylo | `Apache-2.0` server, Chromium runtime | Proprietary managed Chromium | `Apache-2.0` Track A |
| **Footprint** | Cloudflare: `57.8 MiB` screenshot; Docker idle `~350 MiB` | Docker plus Chromium, `Unmeasured` | Cloudflare: `271.0 MiB` screenshot | Static default, lazy `0 MiB` idle |
| **Offline / air-gap** | Local Docker works; untrusted sites unsafe | Self-host Docker | Cloud account | `AirgapLocal` fail-closed |
| **Extensibility** | CDP, Puppeteer, Playwright, MCP samples | REST plus CDP | CDP | `@eN`, Tier A pipe CDP, Tier B pixels |
| **Governance** | Cloudflare repo, experimental | Steel OSS plus cloud | Cloudflare managed | First-party ADE policy |

TCO notes: local Kitesurf software cost is `$0`. Production Dynamic Workers require Workers Paid. Pricing beyond that plan is `Undisclosed` in this dossier. Sharbh idle target remains `<50 MiB` `srxd`.

---

## Jobs-to-be-Done, Personas, and Switching Costs

| Persona | Primary Job | Current Friction | Switching Cost | Sharbh Wedge |
| :--- | :--- | :--- | :--- | :--- |
| **Agent platform engineer** | Give each agent a cheap isolated browser. | Chromium memory and container cost. | Medium: CDP clients reuse; Workers account needed in production. | First-party HTML engine plus Cedar egress. |
| **QA engineer** | Screenshot and extract compatible pages in CI. | Docker image still warns against untrusted sites. | Low for Playwright CDP samples. | Loopback probe plus untrusted taint. |
| **Security operator** | Keep page JS off the ADE host. | Local Kitesurf lacks a hardened sandbox. | Low to refuse local untrusted use. | Static default, Tier A allowlist, Tier B microVM. |
| **Docs researcher** | Read Wikipedia, MDN, and article pages. | Compatibility is site-specific. | Low: playground try-before-adopt. | HTML extract tagged `UntrustedExternal`. |

Lock-in traps: Workers Paid Dynamic Workers; unauthenticated public URLs; CDP clients that assume full Chrome.

---

## STRIDE Threat Model

| Category | Threat Scenario | Current Mitigation | Residual Gap |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Attacker hosts a fake login or WebMCP tool list. | Isolated page jar and CORS checks. | Tag all page output `TrustRank::UntrustedExternal`. |
| **Tampering** | Hostile HTML mutates agent-visible DOM after snapshot. | Fresh isolate per navigation. | Bind `@eN` handles to `frame_epoch`. |
| **Repudiation** | Unauthenticated CDP client drives the engine. | Access gateway on deployed Workers. | Local engine still has no auth. Log CDP in `srx-audit.db` if used as `Interop`. |
| **Information Disclosure** | Page fetches `169.254.169.254` or host loopback. | Default private-network deny. | Never enable `KITESURF_ALLOW_PRIVATE_NETWORK` in Sharbh configs. |
| **Denial of Service** | Heavy page or Wasm compile exhausts isolate memory. | Stateless renderer restart. | Cap sessions, bytes, and TTL in `srx-policy`. |
| **Elevation of Privilege** | Page JS escapes isolate into engine or host. | Dynamic Worker boundary on Cloudflare. | Local `workerd` is not a hardened sandbox. Keep Kitesurf out of `srxd`. |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Unauthenticated CDP on a public port** | Critical | Medium | Full engine and egress abuse | Port scan / Access audit | Bind loopback only; require gateway. |
| **Local untrusted site on `workerd`** | High | High | Host process compromise | README warning ignored | Refuse untrusted local use. |
| **SSRF through private-network opt-in** | Critical | Low | Cloud metadata or LAN | Egress policy check | Keep private-network deny. |
| **Incomplete JS or CSS on a target site** | Medium | High | Wrong screenshot or extract | WPT and visual diff | Fall back to Tier A or Tier B. |
| **Docker idle RSS about `350 MiB`** | Medium | High | Host memory pressure | RSS monitor | Reap idle engine; keep `srxd` lazy. |
| **WPT skip set hides gaps** | Medium | Medium | False compatibility confidence | Disclose skipped files | Gate on enrolled plus skip counts. |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Agent platform teams on Cloudflare that need cheaper screenshots and HTML extraction than Chromium Browser Run. |
| **Positioning & Messaging** | Stateless agent browser on Workers with CDP compatibility and no Chromium container. |
| **Distribution & Acquisition Channels** | `github.com/cloudflare/kitesurf` (`3,390` stars), `kitesurf.dev`, Browser Run docs, Docker `ghcr.io/cloudflare/kitesurf`, Homebrew CLI mention on the playground. |
| **Pricing, Packaging & Monetization** | Open-source engine is `$0`. Production Dynamic Workers need Workers Paid. Browser Run beta limits apply. Exact commercial rates are `Undisclosed` here. |
| **Sales Motion & Adoption Loop** | Playground try, local Docker CI, then deploy to a Cloudflare account behind Access. |
| **Ecosystem, Partnerships & Moats** | CDP client reuse, Workers isolation, Blitz/Stylo/Boa stack, and public WPT dashboard. |
| **Retention, Expansion & Risks** | Compatibility gaps, local sandbox warning, paid isolate requirement, and Cloudflare platform lock-in. |

### Sharbh Counter-GTM Playbook

* **Optional Interop:** Attach `srx-webview` to a loopback Kitesurf CDP endpoint only after operator enablement, origin allowlist, and default-deny CDP methods.
* **First-party path:** Build an allowlisted HTML engine inside `srx-webview` per [design/html.md](../../design/html.md). Keep Track A free of Workers and Stylo.
* **Boundary messaging:** Keep Cloudflare accounts, `workerd`, and unauthenticated CDP outside `srxd`. Tag extracts `UntrustedExternal`.

---

## How Sharbh Surpasses or Uses This

### What Makes Kitesurf Effective Today

* It gives agents HTML parse, CSS, JavaScript, screenshots, and PDF without a Chromium process.
* CDP lets Puppeteer, Playwright, and Chrome DevTools attach with little client change.
* Cloudflare reports large CPU and memory savings versus Chromium on screenshot and HTML extraction.
* Public WPT and playground pages make compatibility inspectable.

### How Sharbh Outperforms or Uses It

* **Optional `Interop` only:** A local or operator-hosted Kitesurf endpoint can serve compatible pages behind the existing L4 CDP mediator and `Cedar` origin rules ([ADR-0037](../../adr/0037-browser.md), [ADR-0001](../../adr/0001-ui.md), freeze IDs `FF-095`–`FF-098`).
* **Stronger host policy:** Sharbh already fail-closes vault domains, SSRF, `AirgapLocal`, `WebviewApprovalReceipt`, and `TrustRank::UntrustedExternal`. Kitesurf leaves authentication to the embedder.
* **First-party engine:** [design/html.md](../../design/html.md) adds a license-clean HTML path inside `srx-webview` with zero new crates and zero Stylo linkage. Keep `srx-policy`, `srx-sandbox`, and `srxd` as the host walls.
* **Hostile origins:** Unlisted origins stay on Tier B `Mandrh` pixels or fail closed. Sharbh does not silently move them onto local `workerd`.

### Structural Weaknesses Sharbh Refuses to Inherit

* Unauthenticated CDP or HTTP engine ports.
* Local `workerd` as the untrusted-page sandbox.
* `MPL-2.0` Stylo or Blitz graphs inside Track A.
* Cloudflare Dynamic Workers as the primary ADE runtime.
* Private-network opt-in that reaches loopback or metadata addresses.
* Docker idle RSS on the order of `350 MiB` inside the `<50 MiB` `srxd` budget.

---

## Primary Sources

* [cloudflare/kitesurf repository](https://github.com/cloudflare/kitesurf)
* [Kitesurf README](https://github.com/cloudflare/kitesurf/blob/main/README.md)
* [Kitesurf SECURITY.md](https://github.com/cloudflare/kitesurf/blob/main/SECURITY.md)
* [Kitesurf playground](https://kitesurf.dev/)
* [Kitesurf WPT dashboard](https://kitesurf.dev/wpt)
* [Kitesurf WPT report 2026-12-18](https://kitesurf.dev/wpt/latest.md)
* [Introducing Kitesurf](https://blog.cloudflare.com/kitesurf/)
* [Kitesurf is now open source](https://blog.cloudflare.com/kitesurf-open-source/)
* [WebMCP on Cloudflare](https://blog.cloudflare.com/webmcp/)
* [Tag 2026.12.7](https://github.com/cloudflare/kitesurf/releases/tag/2026.12.7)
* [Blitz](https://github.com/DioxusLabs/blitz)
* [Stylo](https://github.com/DioxusLabs/stylo)
* [Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/)

---

## Cross-References

* [Steel Browser](../steel-browser/README.md)
* [Playwright MCP](../playwright-mcp/README.md)
* [Chrome DevTools MCP](../chrome-devtools-mcp/README.md)
* [anomalyco/browse](../browse/README.md)
* [Browser-Use](../browser-use/README.md)
* [Split-tier browser design](../../design/browser.md)
* [Agent HTML engine design](../../design/html.md)
* [ADR-0037](../../adr/0037-browser.md)
* [ADR-0057](../../adr/0057-html.md)
* [Apps Engines](../../design/apps.md)
* [ADR-0056](../../adr/0056-apps.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 8C)
* [Sharbh Concept Brief](../../design/sharbh.md)
* [Dossier Catalog](../README.md)
