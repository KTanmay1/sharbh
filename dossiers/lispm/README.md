# LispM (`LispMachineLab/lispm`)

* **Category:** Track 2 — Multi-Agent Orchestrators & Worktree Control Planes
* **Source / Distribution:** [LispMachineLab/lispm](https://github.com/LispMachineLab/lispm) *(`lispm.ai`)*
* **Access & License:** Open-source copyleft, **`AGPL-3.0-or-later`** across core repos (`lispm`, `lispm-agent`, `lispm-kernel`, `lispm-desktop`, `lispm-ui`, `lispm-security`, `lispm-auth`, `lispm-remote`, `lispm-acp`, `lispm-store`, `lispm-kit`, `lispm-finder`, `lispm-prebuilt`); formal proof repo `harness-conjugacy` is **`MIT`** *(clean-room analysis only; zero code, template, prompt, or schema reuse)*
* **Language / Stack:** Emacs Lisp (GNU Emacs 30.1+/32), Common Lisp (SBCL `lispm-kernel`), Rust (`lispm-remote`, `lispm-gl`, Yew website), Swift (`lispm-browser`), C (`lispm-doom`), Lean 4 (`harness-conjugacy`)
* **Sharbh Verdict:** **Disqualified**
* **Source Entry:** **LispM** (`LispMachineLab/lispm`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `LispMachineLab/lispm` | SPDX `AGPL-3.0-or-later` | release `v0.34.2` | stars `119` | pushed `2026-12-31` | verified `2027-01-01` (`github-rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Partial | Provides `install.sh`, `install.ps1`, and headless Emacs batch/test commands; no standalone agent CLI binary. |
| **TUI** | Full | Runs inside text-terminal Emacs via `lispm-terminal`, `lispm-ui-raster`, character dialogs, and ASCII QR pairing. |
| **Desktop GUI** | Full | Ships `lispm-desktop` with Genera 2.0, Mac OS 9, and Windows 3.2 skins, `lispm-ui` SVG controls, and `lispm-finder`. |
| **IDE** | Full | Runs inside GNU Emacs 30.1+/32 buffers with `xref`, `eglot`, `flymake`, `edit_definition`, `eval_definition`, and `ert_run`. |
| **Web** | Partial | Hosts a Yew site and the `lispm.ai/remote` WebAssembly client for `lispm-remote`; ships no full web IDE. |
| **Mobile** | Companion | Browser-based QR-paired `lispm-remote` controls agents over Rings P2P WebRTC; Android Emacs UI fixes tracked in `#302`. |
| **Tablet** | Companion | Reuses the `lispm-remote` mobile web client; provides no dedicated tablet shell. |
| **TV** | None | Ships no 10-foot wallboard display or read-only kiosk mode. |

### Hidden Flags, Environment Variables, and Wrappers

* **Install and runtime overrides:** `LISPM_EMACS=32` selects experimental Emacs 32 builds; `LISPM_EMACS_BIN` points installers to a custom binary; `LISPM_AGENT` and `LISPM_KIT` override checkout paths for tests.
* **Plain-data release manifest (`components.eld`):** Pins compatible tags across `lispm-ui`, `lispm-kernel`, `lispm-auth`, `lispm-security`, `lispm-agent`, and `lispm-desktop` as data that Emacs reads and never evaluates.
* **Git-pinned native checksums (`lispm-prebuilt`):** Stores SHA-256 digests in signed Git history (`*-sums.eld`) beside the Lisp code; refuses release assets that fail digest checks.
* **Remote execution roots (`TRAMP`):** Agent roots accept `/ssh:vm:/work/` and `/docker:box:/work/` paths; file tools act remotely while `eval_elisp` stays inside the local Emacs image.
* **Verified organization scale:** `39` public repos under `LispMachineLab`; `lispm` has `119` stars, `14` forks, and `4` open issues; `harness-conjugacy` has `40` stars (`MIT`); `lispm-agent` has `19` stars (`v0.36.2`); `lispm-kernel` has `7` stars (`v0.14.0`); `lispm-security` has `1` star; `0` published GHSAs on `lispm`.

---

## Core Concepts and Technical Mechanisms

* **Emacs-as-harness live image (`lispm-core.el`, `lispm-defrole`, `lispm-defagent`):** Models each agent as a Lisp value inside Emacs, not an OS process. Standing agents and `lispm-characters.el` personas persist across restarts.
* **Buffer-as-context Org transcripts (`lispm-transcript.el`):** Stores every conversation as an editable Org document with `:ignore:` tags and private `* Notes` headings excluded from prompts. Enforces byte-exact round-trips for prompt caches, sends `prefix_mismatch_behavior: "drop_block"` on history edits, and exposes `M-x lispm-show-request`.
* **Derived chat view (`lispm-chat.el`):** Draws a terminal-style chat UI from the hidden Org buffer and owns zero state of its own.
* **Genera-style typed presentations (`lispm-inspect.el`, `lispm-hyperbole.el`):** Tags rendered text with the `lispm-object` property (`file+line`, `symbol`, `tool`, `call`, `agent`). Pressing `RET` invokes `lispm-act` by type; `lispm-inspect` and tool `inspect_agent` show one agent whole.
* **Live-image reply grounding (`lispm-ground.el`):** Parses code inside model replies using an isolated obarray. Checks symbol names, function arities, and file paths against the live image, underlining `undefined`, `arity`, and `missing` items inline.
* **Condition/restart recovery (`lispm-signal`, `lispm-restart`):** Pauses failed or halted turns at a `WAITING Condition:` Org heading that offers named restarts instead of blind aborts.
* **Replayable policy-mediated execution (`lispm-lisp.el`):** Evaluates restricted Elisp without pausing mid-call for approvals. Aborts at the waiting tool call, then replays pure logic from the start with memoized prior tool results.
* **Definition-level editing (`lispm-develop.el`):** Replaces, evaluates, and tests definitions directly via `edit_definition`, `eval_definition`, `ert_run`, `xref_definitions`, and `flymake_diagnostics`.
* **Mandatory `why` and TODO approvals (`lispm-deftool`, `lispm-agenda`):** Adds a required `why` sentence parameter to `write`, `shell`, and `exec` tool schemas. Records approvals as `WAITING` Org headings with diffs, reviewed in chat, Org (`C-c C-y`), `M-x lispm-agenda`, or mobile.
* **Background SBCL sidecar (`lispm-kernel`):** Offloads session scanning, package/TLS downloads, and subprocess execution (`lispm-exec`) to Common Lisp threads. Also provides local HTTP, WebSocket, and an embedded Prolog engine for `lispm-prolog`.
* **Defense-in-depth guard (`lispm-security`):** Scans MCP configs and skills statically, pins trusted MCP tool schema hashes against rug-pull edits, gates toxic flows (untrusted input plus private data before egress), runs opt-in OSV lookups, and only tightens policy.
* **Server socket confinement (`lispm-sandbox--server-places`):** Denies read and write access to `server-socket-dir` and `server-auth-dir` so sandboxed shells cannot call `emacsclient --eval`.
* **Single-declaration UI kit (`lispm-kit`, `lispm-ui`):** `lispm-kit-define-commands` declares each command once (key, menu, enable predicate, button text). `lispm-kit-i18n` keeps model text in `lispm-kit-in-english`. `lispm-ui-frp`, `lispm-ui-spotlight`, and `lispm-office` render dual GUI/TUI views and wait-graph scopes.
* **Sans-I/O P2P remote and ACP (`lispm-remote`, `lispm-acp`):** Rust and WebAssembly `Responder`/`Initiator` state machines run Noise `IKpsk1` pairing and `KK` sessions over Rings WebRTC. `lispm-acp`, `lispm-acp-terminal`, and `lispm-acp-adapters` bridge external CLIs.
* **Formal conjugacy theorem (`harness-conjugacy`):** Lean 4 proof shows `Complete M` is equivalent to `Nonempty (Iso M T)` up to computable value/snapshot bijections. Its scope explicitly notes that unmodifiable host policy must stay outside the overwritable snapshot.

```mermaid
flowchart LR
    Emacs["GNU Emacs Host (lispm-agent, lispm-ui)"] --> Org["Org Transcript Buffer and Presentations"]
    Emacs --> Ground["lispm-ground Isolated Obarray Check"]
    Emacs --> Sec["lispm-security Pinning and Toxic-Flow Guard"]
    Emacs -->|"IPC"| Kernel["SBCL Sidecar (lispm-kernel, Prolog)"]
    Emacs -->|"ACP"| Acp["External CLI Harnesses (lispm-acp)"]
    Emacs -->|"Noise IKpsk1 / KK"| Remote["Rust P2P Bridge (lispm-remote WebRTC)"]
    Sharbh["Sharbh Apache-2.0 Boundary"] --> Block["Disqualified: AGPL-3.0-or-later Clean-Room Only"]
```

---

## Release Notes and Feature Evolution

* **`v0.34.2` (`2026-12-31`, `components.eld`):** Pairs `lispm-agent v0.36.2`, `lispm-desktop v0.34.3`, `lispm-ui v0.18.0`, `lispm-kernel v0.14.0`, `lispm-security v0.5.5`, and `lispm-auth v0.2.14`.
* **4-repo architectural decoupling (`#279`, closed `2026-12-22`):** Split LispM into `lispm-ui`, `lispm-kernel`, `lispm-agent`, and `lispm-desktop`, with `lispm` as the umbrella manifest.
* **Non-blocking ACP runtime (`#267`, `#269`, closed `2026-12-21`):** Added `lispm-acp` with async permission queues, `O(n)` framing, render coalescing, and directory-scoped `terminal/*` handlers.
* **Built-in Office consolidation:** Archived standalone `lispm-office` after folding scene/sprite primitives into `lispm-ui` (`v0.13.0+`) and Office views into `lispm-agent` (`v0.23.0+`).
* **Platform expansion (`#291`, `#304`):** Added FreeBSD 15.2 install support and ecosystem-wide cross-repo boundary linting to prevent upward Desktop imports.
* **Research study (`lispm-paper` v0.10.1):** Published paired macOS sidecar benchmarks and a 6-paper roadmap covering policy, UI, multi-agent delegation, security, and small intent routers.

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `~/.lispm/user/personal.el` (user overrides), `components.eld` (release pins), `~/.emacs.d/lispm-security/` (MCP pins, dismissed findings, OSV cache), and `projects/<project>/{sessions,memory.org,tasks.org,inbox.org}`.
* **Core settings and defaults:**
  * `lispm-kernel-program-source` — Defaults to downloading SHA-256-pinned prebuilt binaries; `'build` compiles from source with SBCL.
  * `lispm-sandbox-level` — Controls OS sandbox confinement for shell commands; `none` disables guard unless `lispm-security-guard` is `t`.
  * `lispm-security-guard` — Defaults to `sandbox` (follows sandbox level); can only tighten policy.
  * `lispm-security-changed-tools` — Hides and denies hash-changed MCP tools by default; `ask` prompts the user instead.
  * `lispm-security-toxic-flows` — Prompts on outbound actions after a session reads untrusted input and private data.
  * `lispm-interface` — Selects derived chat view or raw `org` transcript editing.
  * `lispm-ground-code` — Enables inline live-image grounding checks inside chat replies.
  * `lispm-remote-seeds` — Defaults to `node.rings.rs` for P2P WebRTC rendezvous.
* **Trust scope:** Repository `AGENTS.md`, `CLAUDE.md`, MCP configs, and skills are scanned statically before trust; only user actions can pin servers or dismiss findings.
* **Keybindings and commands:** `C-c C-y` (`lispm-review`), `C-c C-t a`/`n` (TODO approve/deny), `C-c O` (Conversation/Office toggle), `C-g` (interrupt active tool), `M-x lispm-security`, `M-x lispm-agenda`, `M-x lispm-show-request`, and `M-x lispm-remote-pair`.

---

## Developer Workflow Analysis

1. **Session start:** User opens `lispm-terminal` or `lispm-desktop`, picks a role or character, and chats over a hidden Org transcript buffer.
2. **Grounding check:** `lispm-ground.el` flags undefined symbols, arity mismatches, and missing paths inline before the user trusts a reply.
3. **Approval loop:** Mutating tools emit a `why` sentence and a background diff under a `WAITING` heading; the user decides in chat (`1`/`2`/`3`), Org, `lispm-agenda`, or `lispm-remote`.
4. **Recovery path:** Interrupted or failing turns halt at `WAITING Condition:` headings with explicit restarts, while `lispm-lisp.el` replays pure scripts with memoized tool results.
5. **Multi-agent view:** `lispm-office` groups desks by causal `Session` scope (descendants, active wait-links, shared request IDs) rather than dumping unrelated sessions.
6. **Memory and audit:** Project memory (`memory.org`), episodes, and turns commit to Git; `lispm-revert-turn` rolls back per-turn snapshots when buffers have no conflict.

---

## Empirical Metrics and Benchmarks

Verified numbers below come from `LispMachineLab/lispm-paper` (`lispm-kernel` v0.10.1, `84` paired macOS session scans).

| Metric | LispM Measured | Sharbh Clean-Room Target |
| :--- | :--- | :--- |
| **Max Emacs timer lateness (8 streams, 60 pairs)** | `203.99 ms` (Elisp) vs. `1.05 ms` (SBCL sidecar) | `Dormant0Hz` idle; off-thread `DaemonWorker` |
| **Median cold session scan (84 macOS pairs)** | `205.97 ms` (Elisp) vs. `277.70 ms` (SBCL sidecar) | `< 30 MiB` lazy `srx-index` |
| **Combined Emacs + SBCL idle RSS** | `Unmeasured` | `< 50 MiB` `srxd`; `<= 180 MiB` Desktop PSS |
| **SSH TUI idle RSS** | `Unmeasured` | `< 30 MiB` RSS (`srx-tui`) |
| **Token overhead / cache hit rate** | `Unmeasured` | Lossless `CAS` compaction (`P-10`) |
| **P2P WebRTC remote RTT** | `Unmeasured` | `iroh` / `srx-relay` measured in `srx-drive` |

*Note:* The `lispm-paper` numbers measure batch timer lateness, not keyboard or display latency.

---

## Security Posture, CVEs, and User Pain Points

* **Published advisories:** `0` published GitHub Security Advisories on `LispMachineLab/lispm` (verified `2027-01-01`).
* **Sandbox escape defense:** Verified on macOS 27 with `srt 0.0.81` that denying `server-socket-dir` and `server-auth-dir` blocks `emacsclient --eval` from confined shell calls.
* **Linux seccomp note:** Linux denial relies on reading `srt` source rather than live macOS-equivalent runtime tests documented in `DESIGN.org`.
* **Remote-host caveat:** `TRAMP` roots treat remote commands as isolated only if the container does not mount the user's home directory or Emacs config.
* **Static skill inspection:** Because skills run inside Emacs, `lispm-security` scans Elisp ASTs for code advising guards such as `y-or-n-p`.
* **Open upstream pain points:**
  * `lispm#308` — Verbose thinking output cannot be reduced or collapsed easily.
  * `lispm#307` — `lispm-acp` session buffers lack management in `lispm-terminal`.
  * `lispm#301` — Effects do not always compose cleanly (for example `stm` and `fs.*`).
  * `lispm#272` — Kernel ingress wire buffer needs strict bounds and snapshot pagination.
  * `lispm-agent#63` — Inter-agent traffic needs clearer separation from user-facing replies.
  * `lispm-agent#57` — Native Org transcripts need a lighter timeline with explicit editable context.
* **Recent resolved pain points:** Android UI layout/input (`#302`), Hyprland popup fills (`#296`), repeated agent message misdelivery (`lispm-agent#60`), and monorepo snapshot stalls (`lispm-agent#51`).

---

## Architectural Trade-offs and Limitations

* **Shared mutable host image:** Running agents inside Emacs gives deep introspection, yet lets misbehaving code touch the same process as the policy gate. `harness-conjugacy` proves immutable host policy must sit outside the overwritable snapshot.
* **Polyglot stack complexity:** Operating GNU Emacs 30/32, SBCL, Rust, Swift, C, `curl`, MELPA, and WebKit xwidgets complicates builds, packaging, and cross-OS parity.
* **Flat Org-file ceiling:** Re-parsing Org files on every request works for solo users, but struggles on large monorepos and concurrent multi-agent DAGs compared with single-writer SQLite and `CAS`.
* **Retro chrome trade-off:** Classic Mac OS 9, Genera 2.0, and pixel-art Office themes aid discovery but add visual noise versus quiet WCAG/`CVD`-safe workbenches.
* **Copyleft license block:** `AGPL-3.0-or-later` across core repos blocks commercial embedding and direct linkage inside `Apache-2.0` Sharbh crates.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| Deep Emacs/Org integration with editable transcripts, typed presentations, and live-image reply grounding. Strong security primitives (MCP hash pinning, toxic-flow gating, Git-pinned binary sums) and a Lean 4 formal model (`harness-conjugacy`). | `AGPL-3.0-or-later` license blocks reuse. Shared single-threaded Elisp address space requires an SBCL sidecar and static guard scans. Polyglot stack and retro chrome increase maintenance and footprint. |
| **Opportunities** | **Threats** |
| High demand among Emacs and power users for inspectable context, replayable code tools, and P2P mobile approvals without vendor lock-in. | Fast-moving pure-Rust ADEs and vendor CLIs offer lower RAM, true process isolation, and stronger enterprise compliance. Flat Org files hit scaling limits under parallel multi-agent fleets. |

* **Strategic takeaway:** LispM's conceptual depth exceeds most CLI wrappers, yet its `AGPL-3.0` license and shared Emacs runtime restrict adoption outside Lisp/Emacs circles.

---

## Competitive Positioning and TCO

| Dimension | LispM | Emacs / CLI Harnesses (`Doom Emacs`, `Claude Code`, `OpenCode`) | Sharbh Target |
| :--- | :--- | :--- | :--- |
| **Pricing / TCO** | Free `AGPL-3.0-or-later` + BYO model APIs | `Doom` `MIT` + Emacs `GPL-3.0`; `Claude Code` proprietary; `OpenCode` `MIT` | Free `Apache-2.0` core + local-first BYO models |
| **Idle Footprint** | `Unmeasured` (Emacs 30/32 + SBCL sidecar) | Emacs + plugins; Bun/Node CLIs | `< 50 MiB` `srxd`; `<= 180 MiB` Desktop PSS; `< 30 MiB` TUI |
| **Offline / Air-Gap** | Local-first files; optional Rings P2P & OSV lookup | Varies; cloud CLIs require internet | `AirgapLocal` fail-closed default |
| **Extensibility** | Elisp skills, `lispm-store`, MCP, ACP, Common Lisp | Elisp, MCP, TS plugins | `WASI 0.3`, `MCP`, `ACP v2`, `Cedar` gates |
| **Governance / License** | `AGPL-3.0-or-later` (core), `MIT` (`harness-conjugacy`) | Mixed (`GPL-3.0`, proprietary, `MIT`) | Pure `Apache-2.0` core (`ADR-0019`, DCO-only) |

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Primary personas:** GNU Emacs power users, Common Lisp / PL researchers, and privacy-minded engineers who demand inspectable agent context and local approvals.
* **Primary jobs won:** Live in-editor coding with agents, inspecting exact prompt JSON, editing conversation history like source text, and approving remote agent calls from a phone with zero central server.
* **Lock-in traps:** Custom Elisp skills, `lispm-store` extensions, and Org-specific transcript tags (`:ignore:`, `WAITING Condition:`) tie workflows tightly to GNU Emacs.
* **Migration friction:** High for non-Emacs teams; moderate for Emacs users who rely on `lispm-characters` or `lispm-prolog`.
* **Churn triggers:** Main-thread pauses on large repos (`lispm-agent#51`), verbose thinking clutter (`#308`), Android/Hyprland UI bugs, and `AGPL-3.0` compliance blocks.

---

## STRIDE Threat Model

| Threat | Mechanism in LispM | Sharbh Clean-Room Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Malicious MCP server or skill mimics trusted tool metadata or prompts. | Pin tool schema hashes, isolate `Zone-0` `SafetyCapsule`, and enforce signed `ApprovalReceipt` (`P-03`). |
| **Tampering** | Compromised release assets or rug-pull MCP schema changes alter behavior silently. | Store binary checksums in signed Git history and verify `CAS` digests before execution (`P-05`). |
| **Repudiation** | Edited Org transcripts or unlogged Elisp calls obscure who changed what. | Separate monotonic `srx-audit.db` Merkle hash chain from mutable user projections (`P-05`). |
| **Information Disclosure** | Toxic flow leaks private files via outbound MCP/HTTP after untrusted reads. | Enforce `TrustRank` taint tracking, `AirgapLocal` default, and `K-INV-12` secret scrubbing (`P-02`). |
| **Denial of Service** | Unbounded kernel ingress buffers (`#272`), runaway Elisp loops, or large monorepo snapshots (`#51`). | Bound IPC frame buffers, fuel-limit `srx-wasm` PTC scripts, and evict lazy `srx-index` first (`P-07`). |
| **Elevation of Privilege** | Sandboxed shell calls `emacsclient --eval` or skill advises `y-or-n-p`. | Isolate `srxd`, `srx-jail`, and `Cedar` outside the agent address space with zero ambient secrets (`P-02`). |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery / Mitigation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Skill advises Emacs guard (`y-or-n-p`) | Critical | Low | Entire host Emacs session | `lispm-security` AST scan | Process isolation in Sharbh (`srxd` + `Cedar` outside agent) |
| Sandboxed shell reaches `emacsclient` socket | Critical | Low | Arbitrary host Elisp exec | `srt` macOS Seatbelt test | No ambient IPC sockets exposed to `srx-jail` workers |
| Silent MCP tool schema rug pull | High | Medium | Agent calls hijacked tool | Pinned schema hash diff | Hide changed tools and require explicit re-pin |
| Org re-parse stalls on large monorepo | Medium | High | UI freeze and dropped frames | Timer lateness metrics | Off-thread `srxd` SQLite + `CAS` delta projections |
| Unbounded kernel ingress buffer (`#272`) | Medium | Medium | High RAM or OOM | Issue `#272` buffer audit | Backpressure and bounded frame sizes on `srx-proto` |
| Misrouted inter-agent message (`#60`) | Medium | Medium | Wrong session executes task | Recipient ID mismatch | Immutable session IDs and lease-bound DAG dispatch |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Individual Emacs developers, Lisp enthusiasts, and PL/systems researchers adopting local-first AI harnesses. |
| **Positioning & Messaging** | "An AI agent harness built on GNU Emacs and the ideas of the Lisp Machine, fifty years in the making." |
| **Distribution & Acquisition Channels** | GitHub umbrella (`lispm`), `lispm.ai` curl/PowerShell installers, `lispm-store`, and academic preprints (`harness-conjugacy`, `lispm-paper`). |
| **Pricing, Packaging & Monetization** | Free `AGPL-3.0-or-later` OSS distribution with zero SaaS relay (`lispm-remote` uses Rings P2P). |
| **Sales Motion & Adoption Loop** | Viral retro desktop demos, classic AI nostalgia apps (`SHRDLU`, `MYCIN`, `DOOM`), and Emacs community word of mouth. |
| **Ecosystem, Partnerships & Moats** | `39` focused repos, `ACP` adapters for external CLIs, reusable `lispm-kit`/`lispm-ui` SDK, and formal Lean 4 theory. |
| **Retention, Expansion & Risks** | Deep Emacs customization drives retention; `AGPL-3.0`, Emacs-only UX, and polyglot complexity cap enterprise expansion. |

### Sharbh Counter-GTM Playbook

* **Wedge & target trigger:** Offer LispM-caliber inspectability (reply grounding, typed presentations, exact request views, mandatory `why` approvals) with zero Emacs prerequisite and zero `AGPL-3.0` risk.
* **Migration & proof-of-value:** Deliver pure-Rust `Apache-2.0` binaries across `Desktop`, `TUI`, `Web`, `Mobile`, `CLI`, and `--kiosk-tv` with process-isolated `Cedar` security that satisfies enterprise buyers.

---

## How Sharbh Surpasses or Uses This

### What Makes LispM Effective Today

LispM turns fifty years of Lisp Machine ergonomics into concrete agent mechanics: editable Org contexts with `lispm-show-request`, inline live-image reply grounding, Genera-style typed presentations, Condition/Restart turn recovery, mandatory `why` tool justifications, MCP schema hash pinning, toxic-flow taint guards, sans-I/O P2P remote pairing, and a Lean 4 formal boundary proof.

### How Sharbh Outperforms or Uses It

Sharbh marks LispM **`Disqualified`** because core repositories use **`AGPL-3.0-or-later`** (`P-01`, [ADR-0019](../../adr/0019-licensing.md)). Sharbh copies zero code, templates, prompts, or schemas from LispM. Instead, Sharbh applies clean-room pure-Rust `Apache-2.0` lessons across existing subsystems:

* **Reply grounding (`P-04`):** Add a zero-LLM pass in `srx-index` and `srx-kit` checking cited paths, symbols, and flags against the live index.
* **Typed presentations and inspector ([workbench.md](../../design/workbench.md)):** Use data-only `PresentationSpan` tags and a read-only agent inspector across surfaces (`INV-SURF-02`).
* **Condition/restart recovery and replay ([codemode.md](../../design/codemode.md)):** Generalize `CMD_PTC_RESUME` to typed recovery menus and evaluate memoized replay alongside `srx-ptc-ckpt-v1`.
* **Mandatory `why` and supply-chain pins (`P-02`, `P-03`, `P-15`):** Require short `why` fields on mutating tool schemas, enforce MCP schema hash pinning with `TrustRank` toxic-flow gates, and keep native asset checksums inside signed Git history.
* **Host-independence walls ([apps.md](../../design/apps.md)):** Mirror LispM's cross-repo lint via `cargo xtask wall check` and single-source command declarations inside `srx-kit`.
* **Editable context projection ([outliner.md](../../design/outliner.md)):** Expose lossless Markdown projections with private notes and wire request inspection while keeping `srx-kernel.db` single-writer truth.

### Structural Weaknesses Sharbh Refuses to Inherit

* **No `AGPL-3.0` contamination:** Core Sharbh stays strictly `Apache-2.0` (`ADR-0019`) with `#![forbid(unsafe_code)]`.
* **No shared mutable host address space:** `srxd`, `Cedar`, and `srx-jail` stay out-of-process from agents and UI, matching `harness-conjugacy`'s own scope caveat.
* **No polyglot runtime sprawl:** Avoids shipping Emacs 30/32, SBCL, Swift, C, `curl`, and WebKit xwidgets together.
* **No retro skeuomorphic chrome:** Keeps the calm, high-contrast, WCAG/`CVD`-safe resting shell (`P-14`).
* **No flat-file scaling bottleneck:** Uses single-writer SQLite, `CAS`, and Merkle hash chains instead of re-parsing flat Org files on each turn.

---

## Primary Sources

* [LispMachineLab/lispm](https://github.com/LispMachineLab/lispm) — Top-level umbrella repository (`AGPL-3.0-or-later`, `v0.34.2`)
* [components.eld](https://github.com/LispMachineLab/lispm/blob/main/components.eld) — Plain-data component release manifest
* [LispM Website](https://lispm.ai/) — Official project documentation and installers
* [LispMachineLab/lispm-agent](https://github.com/LispMachineLab/lispm-agent) — Core Emacs Lisp agent runtime (`v0.36.2`)
* [lispm-agent DESIGN.org](https://github.com/LispMachineLab/lispm-agent/blob/main/DESIGN.org) — Architecture, grounding, presentations, restarts, and sandbox design
* [LispMachineLab/lispm-kernel](https://github.com/LispMachineLab/lispm-kernel) — SBCL Common Lisp sidecar runtime (`v0.14.0`)
* [LispMachineLab/lispm-security](https://github.com/LispMachineLab/lispm-security) — Static scan, MCP hash pinning, and toxic-flow guard (`v0.5.5`)
* [LispMachineLab/lispm-ui](https://github.com/LispMachineLab/lispm-ui) — Shared GUI/TUI widget and SDK layer (`v0.18.0`)
* [LispMachineLab/lispm-remote](https://github.com/LispMachineLab/lispm-remote) — Rust/WASM Noise `IKpsk1`/`KK` P2P WebRTC remote
* [LispMachineLab/lispm-acp](https://github.com/LispMachineLab/lispm-acp) — Standalone ACP client, terminal host, and adapters
* [LispMachineLab/harness-conjugacy](https://github.com/LispMachineLab/harness-conjugacy) — Lean 4 formalization (`MIT`)
* [LispMachineLab/lispm-paper](https://github.com/LispMachineLab/lispm-paper) — ACM review draft and v0.10.1 sidecar benchmarks

---

## Cross-References

* [Landscape Matrix](../../design/landscape.md)
* [Sharbh Concept Brief](../../design/sharbh.md)
* [Desktop Workbench](../../design/workbench.md)
* [Code Mode v0.2.0](../../design/codemode.md)
* [Outliner Core](../../design/outliner.md)
* [Modular Apps Architecture](../../design/apps.md)
* [Dossier Catalog](../README.md)
* [Doom Emacs Dossier](../doom-emacs/README.md)
* [Logseq Dossier](../logseq/README.md)
* [Hermes Agent Dossier](../hermes-agent/README.md)
* [ACP Dossier](../acp/README.md)
* [Licensing ADR](../../adr/0019-licensing.md)
