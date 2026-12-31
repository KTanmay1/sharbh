# Taplo

* **Category:** Section 12. CI/CD, Build, Monorepo & Release Automation (Domain D)
* **Source / Distribution:** [tamasfe/taplo](https://github.com/tamasfe/taplo) ([Taplo Docs](https://taplo.tamasfe.dev))
* **Access & License:** Open-source permissive, **`MIT`** (`LICENSE`)
* **Language / Stack:** **Rust** (`edition = "2021"`, `resolver = "2"`, `rust-version = "1.74"`) 6-crate TOML toolkit, formatter, validator, and LSP (`taplo`, `taplo-cli`, `taplo-common`, `taplo-lsp`, `taplo-wasm`, `lsp-async-stub`)
* **Sharbh Verdict:** **Interop**
* **Source Entry:** **Taplo** (`tamasfe/taplo`)
<!-- srx:research:start -->
* **Verified Snapshot:** repo `tamasfe/taplo` | SPDX `MIT` | release `0.10.0` | stars `2457` | pushed `2026-07-28` | verified `2026-12-31` (`github-graphql+rest`)
<!-- srx:research:end -->

---

## Surface Audit

| Surface | Support | Notes |
| :--- | :--- | :--- |
| **CLI** | Full | `taplo` CLI supports `fmt`, `lint`, `check`, `get`, `lsp`, and `completions` (`0.10.0`). |
| **TUI** | None | Non-interactive CLI output only. |
| **Desktop GUI** | None | No bundled desktop shell. |
| **IDE** | Full | Ships `taplo-lsp` language server and `editors/` integrations (`.vscode/`). |
| **Web** | Partial | Ships `taplo-wasm` and `js/` bindings for browser/Node TOML tooling. |
| **Mobile** | None | No mobile app. |
| **Tablet** | None | No tablet UI. |
| **TV** | None | No wallboard display. |

### Hidden Flags, Environment Variables, and Wrappers

* **Verified repository scale:** `2,457` stars, `213` forks, `268` open issues, and `60` open PRs on `tamasfe/taplo` (`master` branch, HEAD `08f343be02` committed and pushed `2026-07-28`).
* **Verified releases:** Latest **`0.10.0`** (`2025-05-23`), after `0.9.3` (`2024-07-31`), `0.9.2` (`2024-07-12`), and `release-taplo__core-0.2.0` (`2024-02-01`).
* **Live Security Advisories (`0`, verified `2026-12-31`):** Zero active GitHub Security Advisories; ships `taplo.toml`, `pyproject.toml`, `docker-bake.hcl`, and `scripts/`, with **no root `SECURITY.md`**.

---

## Core Concepts and Technical Mechanisms

* **Six-crate Rust workspace:** Splits `taplo`, `taplo-cli`, `taplo-common`, `taplo-lsp`, `taplo-wasm`, and `lsp-async-stub` cleanly across CLI, LSP, and browser targets.
* **Lossless concrete syntax tree (`rowan 0.15.3`):** Preserves comments, whitespace, and exact source spans during parsing, linting, and formatting.
* **JSON Schema validation (`schemars 0.8.3`, `serde_json 1.0.78`):** Validates `Cargo.toml`, `pyproject.toml`, and custom configs against JSON Schema definitions.
* **Built-in Language Server (`taplo-lsp`, `lsp-types 0.93.0`, `lsp-async-stub`):** Provides hover docs, completions, formatting, and schema diagnostics inside editors.
* **CLI formatting and completions (`0.10.0`, `clap 4.5.31`):** Adds `completions` subcommand and fixes unexpected-entry error locations (`#680`, `#664`).
* **Formatting rule fix (`0.9.3`, `#634`):** Resolves `[rule.formatting]` overriding defaults outside scoped sections.
* **Remote schema fetching (`reqwest 0.11.9`, `tokio 1.24.2`, `url 2.2.2`):** Downloads remote JSON Schemas on demand — requiring offline pinning inside air-gapped CI.
* **File discovery and concurrency (`glob 0.3`, `globset 0.4.8`, `parking_lot 0.12.0`, `arc-swap 1.5.0`):** Matches workspace TOML globs rapidly while swapping schema caches lock-free.
* **Release binary tuning (`codegen-units = 1`, `lto = "thin"`, `opt-level = 3`, `strip = true`):** Emits compact, fast standalone binaries across platforms.
* **Wide ecosystem bindings (`editors/`, `js/`, `pyproject.toml`, `taplo-wasm`):** Reaches VS Code, npm, Python, and Wasm environments from one Rust core.
* **Why Sharbh uses it as Interop:** **`Taplo`** serves strictly as an optional external TOML formatting and LSP **`Interop`** tool; Sharbh validates its own configs via pure-Rust `cargo xtask`.

```mermaid
flowchart LR
    Toml["Cargo.toml / .srx/*.toml"] --> CST["rowan 0.15.3 Lossless CST (taplo 0.10.0)"]
    CST --> Fmt["taplo fmt / [rule.formatting] (#634)"]
    CST --> Schema["JSON Schema Validation (schemars / reqwest)"]
    Schema --> LSP["taplo-lsp / taplo-wasm / CLI"]
    Sharbh["Sharbh / srx-verify (TOML Format Interop)"] --> Fmt
```

---

## Release Notes and Feature Evolution

* **`0.10.0` (`2025-05-23`, `master` `08f343be02` `2026-07-28`, `2,457` stars, `MIT`):** Added `completions` subcommand and fixed incorrect error locations for unexpected entries (`#680`, `#664`).
* **Sparse release cadence:** Followed `0.9.3` (`2024-07-31`, `[rule.formatting]` fix `#634`), `0.9.2` (`2024-07-12`), and `release-taplo__core-0.2.0` (`2024-02-01`).

---

## Application Settings, Keybindings, and Configuration Schema

* **Configuration paths:** `taplo.toml` / `.taplo.toml` (`include`, `exclude`, `[formatting]`, `[[rule]]`, `[schema]`) and CLI flags (`--check`, `--diff`, `--no-auto-config`, `--cache-path`).
* **Trust scope:** Default schema catalog fetching issues outbound HTTP requests via `reqwest 0.11.9`; pass offline flags or local schema paths inside air-gapped CI.
* **Keybindings:** Editor shortcuts come from `taplo-lsp` client integrations inside `.vscode/` and compatible LSP editors.

---

## Developer Workflow Analysis

1. **Format TOML offline:** Run `taplo fmt --check` for fast deterministic formatting checks on `Cargo.toml` and `taplo.toml`.
2. **Disable remote schema fetches in air-gapped CI:** Pin local schema files instead of pulling remote URLs over `reqwest 0.11.9`.
3. **Run LSP locally:** Connect editors to `taplo-lsp` for hover docs and schema validation.
4. **Monitor TOML 1.1 parity:** Verify newer TOML 1.1 syntax edge cases given the older `0.10.0` release baseline.

---

## Empirical Metrics and Benchmarks

* **Adoption signal:** `2,457` stars, `213` forks, `268` open issues, and `60` open PRs on `tamasfe/taplo` (`MIT`).
* **Format latency:** `Unmeasured` inside the Sharbh benchmark harness.
* **Idle RSS:** `Unmeasured` (short-lived CLI; `taplo-lsp` daemon not benchmarked).

---

## Security Posture, CVEs, and User Pain Points

* **Live GitHub Security Advisories (`0`, verified `2026-12-31`):** Zero active advisories reported on `tamasfe/taplo`.
* **Missing root `SECURITY.md`:** Lacks a formal vulnerability disclosure policy file in the repository root.
* **Aging dependency baseline (`reqwest 0.11.9`, `tokio 1.24.2`, `toml 0.7`, `lsp-types 0.93.0`):** Carries older network and async crate lines that warrant offline operation in hardened environments.
* **Slow maintenance backlog:** `268` open issues, `60` open PRs, and infrequent releases (`0.10.0` in May 2025) slow fixes for modern TOML specs.

---

## Architectural Trade-offs and Limitations

* **Lossless `rowan` CST vs. `toml_edit`:** Preserves rich IDE formatting and error spans cleanly, at higher crate complexity.
* **Automatic remote schema catalog vs. offline determinism:** Great editor DX out of the box, yet introduces network flakiness and privacy leaks in offline CI.
* **Multi-surface bindings (`js/`, `pyproject.toml`, `taplo-wasm`):** Broad reach while raising release and issue-triage overhead.

---

## SWOT Analysis

| Strengths | Weaknesses |
| :--- | :--- |
| **`MIT`**, `2,457` stars, `0` GHSAs, `rowan` CST. | Outdated `reqwest 0.11.9` / `tokio 1.24.2`. |
| Built-in `taplo-lsp`, `taplo-wasm`, schemas. | `268` issues, slow cadence, no root `SECURITY.md`. |

| Opportunities | Threats |
| :--- | :--- |
| Standard formatter for Rust `Cargo.toml` files. | Remote schema fetches break air-gapped CI. |
| Reusable `taplo-wasm` browser validation. | Competes with `dprint` TOML plugins. |

* **Strategic takeaway:** Keep **`Taplo`** strictly as an optional external **`Interop`** formatter and LSP used offline for `Cargo.toml` hygiene.

---

## Competitive Positioning and TCO

| Dimension | Taplo (`0.10.0`) | dprint (`v0.54.3`) | typos (`v1.53.0`) | Sharbh Core (`srxd`) |
| --- | --- | --- | --- | --- |
| Primary license | **`MIT`** | **`MIT`** | **`Apache-2.0`** / **`MIT`** | Clean-room `Apache-2.0` core |
| Verdict in Sharbh | **`Interop`** | **`Interop`** | **`Interop`** | Core platform |
| Implementation lang | Rust (`edition = "2021"`) | Rust + Wasm | Rust (`edition = "2024"`) | Pure Rust |
| Primary role | TOML formatter & LSP | Multi-lang formatter | Source spell checker | Local-first ADE |
| Idle RAM / footprint | `Unmeasured` | `Unmeasured` | `Unmeasured` | `<= 180 MiB` PSS budget (whole ADE) |

* **Operational TCO:** `$0` `MIT` license; prevents manual formatting churn in multi-crate `Cargo.toml` files.

---

## Jobs-to-be-Done, Personas, and Switching Costs

* **Platform engineer:** Enforces consistent `Cargo.toml` ordering and formatting across large Rust workspaces.
* **SRE / operator:** Validates structured TOML deployment manifests against local JSON Schemas before releases.
* **Developer:** Gets live autocomplete and hover docs for `Cargo.toml` and `pyproject.toml` via `taplo-lsp`.
* **Switching costs and lock-in:** Low — `taplo.toml` is concise and formatted TOML stays standard; migration friction stays minimal, and churn triggers include slow upstream TOML 1.1 support, aging `reqwest 0.11` deps, or consolidating formatting into `dprint`.

---

## STRIDE Threat Model

| Category | Risk in Taplo (`0.10.0`) | Mitigation in Sharbh (`srx` / Format Lane) |
| :--- | :--- | :--- |
| **Spoofing** | Spoofed remote JSON Schema catalog URL | Disable remote fetch in CI; pin local schemas |
| **Tampering** | Malicious schema alters validation outcomes | Vendor and hash-check required schemas |
| **Repudiation** | Unformatted TOML merged bypassing check | Run `taplo fmt --check` in CI gates |
| **Information Disclosure** | Outbound schema fetch leaks edited filenames | Run `taplo` offline with zero ambient secrets |
| **Denial of Service** | Massive TOML or regex schema stalls LSP | Scope `taplo.toml` globs and exclude caches |
| **Elevation of Privilege** | Aging `reqwest 0.11.9` / `tokio 1.24.2` flaw | Isolate CLI offline; do not embed in `srxd` |

---

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Blast Radius | Detection | Recovery |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Remote schema fetch fails offline | Low | High | Failed `taplo check` in CI | Network timeout error | Switch to local vendored schemas |
| Formatting rule override regression | Low | Low | Unexpected file diff | `git diff` review | Pin **`0.9.3+`** / **`0.10.0+`** (`#634`) |
| Unexpected entry error line wrong | Low | Low | Confusing lint output | Manual inspection | Upgrade to **`0.10.0+`** (`#680`) |
| Missing `SECURITY.md` disclosure | Low | Low | Slower vulnerability triage | Repo hygiene check | Monitor GitHub Security Advisories |

---

## Go-to-Market (GTM) Strategy

| GTM Dimension | Strategy Analysis |
| :--- | :--- |
| **Target ICP & Buyer** | Rust and Python teams managing large `Cargo.toml` and `pyproject.toml` workspaces. |
| **Positioning & Messaging** | Lossless TOML formatter, validator, and LSP written in Rust with Wasm support. |
| **Distribution & Acquisition Channels** | Distributed via `tamasfe/taplo` (`2,457` stars), crates.io, npm, VS Code, and `taplo.tamasfe.dev`. |
| **Pricing, Packaging & Monetization** | Free **`MIT`** OSS (`$0`); community-maintained under `tamasfe`. |
| **Sales Motion & Adoption Loop** | Even Better TOML VS Code extension adoption drives organic CLI usage. |
| **Ecosystem, Partnerships & Moats** | `rowan` lossless CST, rich schema catalog, and multi-runtime Wasm packaging. |
| **Retention, Expansion & Risks** | Widely embedded in CI (`taiki-e` repos); slowed cadence leaves room for `dprint` plugins. |

### Sharbh Counter-GTM Playbook

* **Offline formatting only:** Run `taplo fmt --check` without outbound schema HTTP requests in CI.
* **No embedded dep:** Keep Taplo's aging `reqwest 0.11` / `tokio 1.24` tree outside Sharbh's `Cargo.lock`.
* **Peer alignment:** Sits beside `dprint` and `typos` in read-only formatting and hygiene lanes.

---

## How Sharbh Surpasses or Uses This

### 1. What Makes Taplo Effective Today

* Capable **`MIT`** Rust TOML suite (`2,457` stars, `213` forks, `0.10.0`) spanning 6 crates (`taplo`, `taplo-cli`, `taplo-common`, `taplo-lsp`, `taplo-wasm`, `lsp-async-stub`), built on `rowan 0.15.3` lossless CST, `schemars 0.8.3`, `completions` (`0.10.0`), error-location fixes (`#680`), and `0` active advisories.

### 2. How Sharbh Outperforms or Uses It

* **External formatter/LSP `Interop`:** Enforces consistent `Cargo.toml` formatting without adding old async/HTTP crates into Sharbh core.
* **Air-gapped posture:** Uses local vendored schemas rather than live `reqwest 0.11.9` downloads in CI.
* **Pure-Rust hygiene:** Validates Sharbh YAML/TOML ledgers natively inside `cargo xtask`.

### 3. Structural Weaknesses That Sharbh Refuses to Inherit

* Triggering unpinned outbound HTTP fetches during routine config linting.
* Leaving core HTTP/async deps (`reqwest 0.11.9`, `tokio 1.24.2`) stagnant across multi-year releases.
* Missing root `SECURITY.md` disclosure policy in widely installed developer LSPs.

---

## Primary Sources

* [tamasfe/taplo Repository (MIT)](https://github.com/tamasfe/taplo)
* [Taplo `0.10.0` Release Notes](https://github.com/tamasfe/taplo/releases/tag/0.10.0)
* [Taplo Documentation](https://taplo.tamasfe.dev)

---

## Cross-References

* [dprint Dossier](../dprint/README.md)
* [typos Dossier](../typos/README.md)
* [actionlint Dossier](../actionlint/README.md)
* [ADE Landscape Matrix](../../design/landscape.md) (Section 12)
* [Sharbh Modular Rust ADE Concept Brief](../../design/sharbh.md)
* [Design Directory Index](../README.md)
