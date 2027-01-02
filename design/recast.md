# Clean-Room Open-Source Walkthrough and Pure-Rust Rewrite Workflow (`/recast`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Implemented (Stage 1 in `SharbhLabs/corpus` `4c91adb`; Stage 2 in `Tantrh/sharbh` `ea5ee6d5c`)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Room A Corpus](./labs.md) | [Rewrite Boundary](./rewrite.md) | [Sovereignty Defense](./sovereignty.md) | [Parallel Workflows](./workflows.md) | [Unified Fix](./fix.md) | [P-01 Clean-Room](../principles/cleanroom.md) | [P-06 Empiricism](../principles/empiricism.md) | [Kernel Spec](../specs/kernel.md) | [ADR-0019](../adr/0019-licensing.md) | [Workspace Rules](../AGENTS.md)

---

## Overview

This design specifies `/recast`, a split-ownership, two-phase workflow for open-source walkthroughs and pure-Rust rewrites. It pairs the extended three-command `labs-sync` tool (`open`, `close`, `sync` in `SharbhLabs/corpus`) with a thin agent door (`.agents/doors/recast.md`, at most `2,200` bytes). It adds an offline verifier (`srx-flow recast verify`) and hands all Room B build work to `/ship <key>`.

Phase 1 (**Room A**) reads scoped upstream behavior with shared MCP memory disabled by operator rule. It writes only `spec.md` and `oracle.yaml` into a local `0700` bundle directory. Phase 2 (**Room B**) runs in a fresh session after Room A closes. It checks mount state, parses `receipt.json`, scans both artifacts, copies verified files to `plan/recast/<key>/`, and registers `plan/tasks/<key>.md` for `/ship <key>`.

Under [design/sovereignty.md](./sovereignty.md) Section 3.1 and [design/labs.md](./labs.md), single-operator separation gives procedural hygiene and deterministic `Bucket D` checks. It does not grant legal clean-room immunity or kernel MAC confinement. Same-operator review and shared model weights still carry memorization risk.

### Document Scope Split

| Document or Repository | Single-Source Scope |
| :--- | :--- |
| `design/recast.md` (this design) | Two-phase Room A/B `/recast` workflow, bundle schemas, offline verifier, `plan/recast/<key>/` handoff, `STRIDE`/`FMEA`, and review ledger. |
| [design/labs.md](./labs.md) | `SharbhLabs` organization custody, `manifest.yaml` schema, hardened Git flags, SHA-256 framing, and curated `<= 25` fork runbook. |
| [design/rewrite.md](./rewrite.md) | `P-01` ban on new `Zone 2` code, `ExitClass` taxonomy, and `.srx/ratchet.toml` ADR removal gate. |
| [design/workflows.md](./workflows.md) | Canonical `Core 7` agent doors table (`13` to `14` when `/recast` lands), worktrees, and Refinery `/land` flow. |
| [design/sovereignty.md](./sovereignty.md) | Sole `Apache-2.0`, `DCO` 1.1, `REUSE.toml`, and single-operator Room A/B legal boundary. |
| [design/business.md](./business.md) and [design/gtm.md](./gtm.md) | Commercial `SWOT`, `TCO`, `JTBD`, and `GTM` frameworks (omitted here because `/recast` is non-commercial). |

---

## Terminology

| Term | Definition |
| :--- | :--- |
| `AdeSpanEvent` | Structured JSONL audit event appended to `<common_git_dir>/srx-flow/events.jsonl` by `queue::emit_event`. |
| `Bucket D` / `Bucket N` | Deterministic checks (`Bucket D`) that govern heuristic LLM reviews (`Bucket N`). |
| `CampaignUsdCap` | Default `$50` per-campaign spend limit defined in [specs/kernel.md](../specs/kernel.md). |
| `Core 7` | Seven target agent runtimes (`Claude`, `Gemini`, `Codex`, `Cursor`, `OpenCode`, `Grok`, and canonical `.agents/`). |
| `EGM` | Elephant-Goldfish Model: primary agent drafts, and fresh-context reviewers audit cold. |
| `ExitClass` | Dependency sunset class (`RoiRewrite`, `DisposableShim`, `Engine`, `Custody`) in [design/rewrite.md](./rewrite.md). |
| `FORBIDDEN_EXT_KEYS` | Keys rejected inside `plan/tasks/<key>.md` `[ext]` tables by `tools/srx-xtask/src/backlog.rs` (for example `url`, `command`, `hook`, `token`). |
| `Foundation` | Canonical verdict tier for permissive third-party crates wrapped behind Sharbh traits ([AGENTS.md](../AGENTS.md)). |
| `K-INV-12` | Secret redaction invariant across logs, stderr, and audit events. |
| `P-01` / `P-06` | Core principles for [clean-room licensing](../principles/cleanroom.md) and [empiricism](../principles/empiricism.md). |
| `Room A` / `Room B` | Isolated upstream study workspace (`Room A`) versus clean-room `Tantrh/sharbh` implementation workspace (`Room B`). |
| `SharbhLabs` | GitHub organization literal for zero-commit reference forks (distinct from prose `"Sharbh Labs"` in `.srx/ste-glossary.toml`). |
| `Zone 2` | Attributed permissive upstream code already inside `sharbh` (new entries are banned per [design/rewrite.md](./rewrite.md)). |
| `44-crate freeze` | Frozen Track A workspace count (`21 + 8 + 5 + 10 = 44`) that requires an ADR to expand. |
| `ecc-memory` / `ck` | Local persistent MCP memory plugins disabled during Room A study sessions. |

---

## The Problem

Five defects block safe open-source walkthroughs and pure-Rust rewrites today:

1. **No airlocked bridge from study to Rust code:** Single-session study holds rival source code and `sharbh/crates/**` in one LLM context window. That leaks rival types, prompts, and idioms and breaks [P-01](../principles/cleanroom.md), [design/labs.md](./labs.md), and [design/rewrite.md](./rewrite.md).
2. **Unbounded fork growth and unsound license checks:** [design/labs.md](./labs.md) tracks `951` curated verified snapshots across Tracks `1` to `16` with no ad-hoc intake path. Publicly forking every one-off target causes unbounded fork growth, asynchronous `POST /forks` (`202 Accepted`) races, roadmap exposure, and DMCA takedown impact. GitHub's `/license` API also returns `NOASSERTION` on dual-licensed targets, misses nested `BSL`, `FSL`, `ELv2`, or `SUL-1.0` files, and truncates recursive Trees responses at `100,000` entries or `7 MiB`.
3. **No offline airlock probe or unmasked scanner:** `eval_hook_guard_with_room_a` in `tools/srx-flow/src/guard.rs` matches read tools (`Read`, `Grep`, `Glob`, `read_file`) when `$SRX_ROOM_A_DIR` is set, yet a probe of `$SRX_ROOM_A_DIR` alone fails open in fresh shells where it is unset. In addition, `crates/srx-lint/src/mask.rs` masks fenced blocks, so `DefaultSteLinter` alone misses pasted code.
4. **Door duplication and excess token cost:** Full 12-section dossier upgrades (`CheckOptions::strict()`, score `>= 95/100`) belong to `/scout`. Build, `EGM` review, and `/land` belong to `/ship`. Combining both flows inside one `<= 3,500`-byte door causes prompt compression and high token spend (illustrative planning estimate: `$15` to `$60` for `0.5M` to `2.0M` frontier-model tokens, risking breach of the `$50` `CampaignUsdCap` in [specs/kernel.md](../specs/kernel.md)).
5. **No safe cross-session audit trail:** Committing copyleft `upstream_sha` values into `Tantrh/sharbh` creates permanent proof of access without legal clean-room immunity. Without a local receipt and redacted `AdeSpanEvent` log, operators cannot verify close time or artifact hashes.

---

## Goals

* **`G-1` (Two-phase Room A/B airlock):** Phase 1 reads scoped upstream behavior with MCP memory disabled by operator rule. It writes only `spec.md` (`<= 65,536` bytes) and `oracle.yaml` (`<= 65,536` bytes). Phase 2 runs in a fresh Room B session.
* **`G-2` (Three-command `labs-sync` with pre-clone license gate):** Keep `labs-sync` to `open`, `close`, and `sync` per [design/labs.md](./labs.md) `D3`. Extend `labs-sync open <owner/repo>` to pin `<ref>` to a 40-hex `upstream_sha`, inspect at most `16` license blobs (`<= 256 KiB` each), reject `truncated: true`, excluded licenses, or unapproved `NOASSERTION`, and fetch shallow detached `HEAD` into `$SRX_ROOM_A_DIR/adhoc/<owner>--<repo>@<sha>`. Remove it on `labs-sync close`. Keep curated `<= 25` forks in the `gh` runbook in [design/labs.md](./labs.md).
* **`G-3` (Offline Room B preflight and split scanner):** `srx-flow recast verify --bundle <path> [--room-a-dir <path>] [--copy-to <dir> --confirm-spec-sha256 <64-hex>] [--json] [--repo <path>]` uses exit codes `0`, `1`, and `2`. It checks mounts with `File::try_lock()`, parses `receipt.json` with `tools/srx-flow/src/json.rs::parse_json`, scans `spec.md` (`mermaid`-only fences) separately from `oracle.yaml`, and copies verified files to `plan/recast/<key>/`.
* **`G-4` (External-only `receipt.json`):** `labs-sync close` is the sole producer of `receipt.json` (`sharbh.recast-receipt/v1`) inside `~/.local/state/srx/recast/<run-id>/` (mode `0700`). Zero `SharbhLabs` URLs or `upstream_sha` values enter `sharbh`.
* **`G-5` (Thin door and `/ship <key>` delegation):** Keep `.agents/doors/recast.md` at most `2,200` bytes. End `/recast verify` at `plan/tasks/<key>.md` registration. Delegate `feat-<key>` worktree creation, Wave 1 and Wave 2 `EGM` reviews, Red-First Rust tests, build, and `/land` to `/ship <key>`. Keep 12-section dossier upgrades inside `/scout`.
* **`G-6` (Frozen crate and `ExitClass` discipline):** Target existing frozen `sharbh` crates (`44-crate freeze`). Cite `ExitClass` and a [P-06](../principles/empiricism.md) trigger for `Foundation` targets. Omit `--new-repo`.
* **`G-7` (Accurate reuse and redacted telemetry):** Reuse `tools/srx-flow` modules (`json`, `report`, `guard`, `lock`, `queue`, `worktree`) directly. Treat `srx-lint`, `srx-dossier`, and `srx-xtask` code as cross-repository reference patterns only. Redact `$SRX_ROOM_A_DIR` and `USERPROFILE` alongside `$HOME` and `repo`, emit `AdeSpanEvent` entries, and register terms in `.srx/ste-glossary.toml` for `srx-lint`.

---

## Non-Goals

* Do not copy code, prompts, templates, verbatim schemas, or Rust tests from Room A into `Tantrh/sharbh`.
* Do not claim legal clean-room immunity or kernel MAC confinement for single-operator workflows.
* Do not add `--promote-corpus`, `--prune-bundles`, or a bare-clone `truncated: true` fallback to `labs-sync`.
* Do not add a `--new-repo` flag inside `/recast`.
* Do not write a custom YAML parser or duplicate STE-100 linting inside `tools/srx-flow/src/recast.rs`.
* Do not rewrite `Core 7` stdin hooks inside `/recast` (`eval_hook_guard_with_room_a` already intercepts read tools when `$SRX_ROOM_A_DIR` is set).
* Do not commit `receipt.json`, `SharbhLabs` URLs, or copyleft `upstream_sha` values into `sharbh`.
* Do not run 12-section dossier rewrites inside `/recast` (use `/scout`).
* Do not edit production code during design resolution.

---

## Locked Design Decisions

* **`D-RC1` (Machine-local bundle staging):** Stage `spec.md`, `oracle.yaml`, and `receipt.json` inside `~/.local/state/srx/recast/<run-id>/` (mode `0700`), outside both `$SRX_ROOM_A_DIR` and `sharbh` Git. After verification, copy only `spec.md` and `oracle.yaml` to `plan/recast/<key>/`.
* **`D-RC2` (Defer token-shingle scan):** Defer `k=8` pre-unmount token-shingle scanning to `Future Improvements`. Ship the split unmasked scanner plus human review at `v0.0.1`.
* **`D-RC3` (Independent Stage 2 delivery):** Stage 2 (`tools/srx-flow/src/recast.rs`, `report.rs`, `.agents/doors/recast.md`) holds zero `SharbhLabs` URLs or `.gitmodules` changes. It lands independently of `Tantrh` cleanup and `mandrh` `.gitmodules` updates in [design/labs.md](./labs.md).

---

## Critical User Journeys (CUJs)

### CUJ 1: Scoped Ad-Hoc OSI Walkthrough in Room A

* **Given:** A maintainer mounts `SRX_ROOM_A_DIR` outside `~/Knowledge/sharbh` and disables `ecc-memory` and `ck`. The target is an OSI-licensed public repository with an explicit feature scope.
* **When:** The maintainer runs `labs-sync open <owner/repo> --ref <ref>` and runs `/recast study`.
* **Then:** `labs-sync` pins `upstream_sha`, passes the bounded license gate, and fetches detached `HEAD` into `$SRX_ROOM_A_DIR/adhoc/<owner>--<repo>@<sha>`. Phase 1 writes `spec.md` and `oracle.yaml` into `~/.local/state/srx/recast/<run-id>/`. Then `labs-sync close --bundle <path>` deletes the checkout, writes `receipt.json`, prints digests and unmount steps, and stops for human review.

### CUJ 2: Cold Room B Preflight and `/ship <key>` Delegation

* **Given:** Room A is closed and unmounted. The maintainer reviewed `spec.md` and `oracle.yaml` and holds `spec_sha256`.
* **When:** In a fresh Room B session, the maintainer runs `srx-flow recast verify --bundle <path> --copy-to plan/recast/<key> --confirm-spec-sha256 <64-hex> --json`.
* **Then:** Preflight checks mount closure, parses `receipt.json`, checks hashes and contamination rules, and emits a redacted `AdeSpanEvent`. It copies only `spec.md` and `oracle.yaml` to `plan/recast/<key>/`. Room B then registers `plan/tasks/<key>.md` with `cargo xtask backlog add` and prints `Next step: /ship <key>`.

### CUJ 3: Fail-Closed Refusal on License Gate Failure

* **Given:** An operator runs `labs-sync open <owner/repo>` on a target that fails one of these rules: it is proprietary, it uses `BSL`, `FSL`, `ELv2`, `SUL-1.0`, or `Commons Clause`, it lacks a license, its tree sets `truncated: true`, it exceeds `16` license blobs, or it returns `NOASSERTION` without `--approve-spdx`.
* **When:** The pre-clone license gate runs.
* **Then:** `labs-sync` exits with code `2`, prints the exact path or rule, fetches zero bytes, and directs proprietary or source-available lookups to `/scout`.

### CUJ 4: Fail-Closed Refusal on Open Room A or Contaminated Bundle

* **Given:** A fresh Room B shell omits `SRX_ROOM_A_DIR`, yet `/Volumes/RoomA` stays mounted, `.labs-sync.lock` holds an active lock, `repos/` or `adhoc/` contains files, or `spec.md` contains a non-`mermaid` fence, `<pre>` tag, prompt sentinel, license header, or source citation.
* **When:** Room B runs `srx-flow recast verify --bundle <path>`.
* **Then:** Preflight exits with code `2`, prints the exact `[RECAST:*]` code and recovery step, and emits a redacted denial event.

---

## Technical Plan (Architecture)

```mermaid
flowchart TD
    Up["Upstream OSS Repository"] --> Open["labs-sync open (Pin SHA and Bounded License Gate)"]
    Open --> Adhoc["Disposable Checkout (SRX_ROOM_A_DIR/adhoc)"]
    Adhoc --> RoomA["Phase 1 Room A (Rival-Only Context, MCP Off)"]
    RoomA --> Bundle["Local Bundle ~/.local/state/srx/recast/run-id (0700)"]
    Bundle --> Close["labs-sync close (Delete Checkout, Write receipt.json)"]
    Close --> Unmount["Unmount Volume and Human Review"]
    Unmount --> Verify["Phase 2 Room B: srx-flow recast verify --copy-to"]
    Verify --> Plan["plan/recast/key and plan/tasks/key.md"]
    Plan --> Ship["Delegate to /ship (Worktree, Tests, Build, /land)"]
```

### 1. Component Ownership and Decoupled Split

| Component | Owner | Role and Boundary |
| :--- | :--- | :--- |
| `labs-sync` (`open`, `close`, `sync`) | External `SharbhLabs/corpus` | Runs pre-clone license gate, ad-hoc checkouts, cleanup, and `receipt.json` creation. Zero `SharbhLabs` URLs enter `sharbh`. |
| `~/.local/state/srx/recast/<run-id>/` | Local host (`0700`) | Stages `spec.md`, `oracle.yaml`, and `receipt.json` outside `$SRX_ROOM_A_DIR` and `sharbh` Git. |
| `tools/srx-flow/src/recast.rs` | `Tantrh/sharbh` | Offline `Bucket D` verifier: mount probe, `receipt.json` check, split scanner, atomic copy, and `AdeSpanEvent`. |
| `plan/recast/<key>/` | `Tantrh/sharbh` | Canonical copy target for verified `spec.md` and `oracle.yaml` (covered by `REUSE.toml` `"plan/**"`). |
| `.agents/doors/recast.md` | `Tantrh/sharbh` | Thin `Core 7` door (`<= 2,200` bytes, `manual: true`) routing `study` and `verify` modes. |
| `/ship <key>` and `/scout` | `Tantrh/sharbh` | Existing doors. `/ship` runs `feat-<key>`, tests, `EGM`, and `/land`. `/scout` runs 12-section dossiers. |

### 2. External `labs-sync` Contract (`SharbhLabs/corpus`)

Command signatures (preserving three commands per [design/labs.md](./labs.md) `D3`):

```text
labs-sync open <slug | owner/repo> [--ref <sha|branch>]
               [--approve-spdx <spdx>] [--bundle-dir <path>] [--json]
labs-sync close --bundle <path> [--json]
```

Reuse hardened Git flags and sorted multi-file SHA-256 framing rules from [design/labs.md](./labs.md) Sections 3.2 and 3.3.

* **Pre-clone license gate:** Pin `--ref` (or default branch) to an immutable 40-hex `upstream_sha` first. Fetch the recursive tree at `upstream_sha` through GitHub Trees API. Fail closed (exit `2`) when `truncated: true`, when matched license blobs exceed `16` (`MAX_LICENSE_BLOBS`), or when any blob exceeds `262,144` bytes (`MAX_LICENSE_BLOB_BYTES`). Check `GET /rate_limit` (`remaining >= matched_blobs + 50`, else exit `3`). Inspect non-symlink `LICENSE*`, `COPYING*`, `UNLICENSE*`, `NOTICE*`, `LICENSES/**`, `EULA*`, `COMMERCIAL*`, and `PATENTS*` blobs. Classify with deterministic SPDX headers and banned phrases (`BSL`, `FSL`, `ELv2`, `SUL-1.0`, `Commons Clause`, `All Rights Reserved`). Direct proprietary or source-available repositories to `/scout`. Refuse unresolved `NOASSERTION` unless `--approve-spdx <spdx>` supplies an allowed OSI identifier.
* **Disposable ad-hoc checkout:** For `<owner/repo>`, run `git init`, `git fetch --depth 1 --no-tags origin <upstream_sha>`, and `git checkout --detach FETCH_HEAD` inside `$SRX_ROOM_A_DIR/adhoc/<owner>--<repo>@<sha>`. Assert `HEAD == upstream_sha`. Set read-only bits with `symlink_metadata`. Create zero `SharbhLabs` forks. Curated `<= 25` forks stay in the `gh` runbook in [design/labs.md](./labs.md).
* **Bundle initialization and close:** `open` derives `<run-id>` as `<slug>-<utc-yyyymmdd>-<short-sha8>` (`^[a-z0-9][a-z0-9-]{2,47}$`), creates `~/.local/state/srx/recast/<run-id>/` (mode `0700`), and records internal intake metadata. After Phase 1 writes `spec.md` and `oracle.yaml`, `labs-sync close --bundle <path>` restores write bits, deletes the checkout (`adhoc/` or `repos/<tier>/<slug>`, where `<tier>` is `permissive` or `copyleft`), hashes `spec.md` and `oracle.yaml`, and writes canonical `receipt.json` (mode `0600`) as the sole producer. It prints `receipt_sha256`, `spec_sha256`, and OS unmount commands (`hdiutil detach` on macOS, `umount` on Linux).

### 3. Machine-Local Bundle, `spec.md`, `oracle.yaml`, and `receipt.json` Schemas

Explicit byte and item limits: `MAX_SPEC_BYTES = 65_536`, `MAX_ORACLE_BYTES = 65_536`, `MAX_RECEIPT_BYTES = 16_384`, and `MAX_ORACLE_CASES = 64`.

* **`spec.md`:** Required H2 sections are `## Overview`, `## Observable Behavior`, `## Inputs and Outputs`, `## Edge Cases`, and `## Invariants`. Contains ASD-STE100 prose and `mermaid` diagrams only (at most `65,536` bytes).
* **`oracle.yaml`:** Human-readable YAML per [AGENTS.md](../AGENTS.md) Section 3 (validated with text checks and size caps; zero custom YAML parser in `srx-flow`):

```yaml
schema_version: 1
feature_scope: "short domain capability label"
oracle_kind: cli_stdio # cli_stdio | wire_frame | transform | state_trace
cases:
  - id: case-01
    input: "observable input or CLI args"
    expected: "observable output, frame, or exit code"
    invariants:
      - "observable state postcondition"
    error_class: none # none | invalid_input | denied | io_error
```

* **`receipt.json` (`sharbh.recast-receipt/v1`):** Machine-generated JSON per [AGENTS.md](../AGENTS.md) Section 3 (canonical hashing), parsed with `tools/srx-flow/src/json.rs::parse_json`. Compute its digest over raw `receipt.json` bytes with zero line stripping:

```json
{
  "schema": "sharbh.recast-receipt/v1",
  "run_id": "example-20270101-abcd1234",
  "spec_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "oracle_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "upstream_repo": "owner/repo",
  "upstream_sha": "0000000000000000000000000000000000000000",
  "license_spdx": "Apache-2.0",
  "license_digest_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "approved_noassertion": false,
  "room_a_closed_utc": "2027-01-01T00:00:00Z"
}
```

### 4. Room B Preflight CLI (`srx-flow recast verify`)

```text
srx-flow recast verify --bundle <path> [--room-a-dir <path>]
                       [--copy-to <plan/recast/key> --confirm-spec-sha256 <64-hex>]
                       [--json] [--repo <path>]
```

`cargo xtask flow` dispatches to `srx-flow` but collapses non-zero child exit codes to `1` (`tools/srx-xtask/src/dispatch.rs`). Run `srx-flow recast verify` directly when checking exit code `2`. Exit codes are `0` (pass), `1` (IO or runtime error), and `2` (airlock, policy, or contamination refusal).

Diagnostic codes: `[RECAST:ROOM_A_OPEN]`, `[RECAST:BUNDLE_INVALID]`, `[RECAST:RECEIPT_MISMATCH]`, `[RECAST:CODE_BLOCK]`, `[RECAST:PROMPT_SENTINEL]`, `[RECAST:LICENSE_HEADER]`, `[RECAST:SOURCE_CITATION]`, `[RECAST:BIDI]`, `[RECAST:CREDENTIAL]`, and `[RECAST:SIZE_LIMIT]`.

Five ordered `Bucket D` checks:

1. **Bundle and mode guard:** Require a non-symlink directory (`0700` on Unix) and regular non-symlink `spec.md`, `oracle.yaml`, and `receipt.json` (`0600` on Unix). Read with `lock::read_regular_utf8_capped` using `MAX_SPEC_BYTES`, `MAX_ORACLE_BYTES`, and `MAX_RECEIPT_BYTES`.
2. **Cross-OS Room A probe:** Probe `$SRX_ROOM_A_DIR`, `--room-a-dir`, `~/Knowledge/room-a`, and macOS `/Volumes/RoomA*`. On Unix, compare `stat` device IDs against the parent directory. On Windows (`#[cfg(not(unix))]`), check reparse points and volume roots. On all operating systems, test `.labs-sync.lock` with non-blocking `File::try_lock()` (never file existence). Confirm `repos/` and `adhoc/` are absent or empty.
3. **`receipt.json` verification and optional atomic copy:** Parse `receipt.json` with `json::parse_json` (rejects duplicate keys). Reject unknown fields. Confirm `schema == "sharbh.recast-receipt/v1"`, valid RFC-3339 `room_a_closed_utc`, `spec_sha256 == report::sha256_hex(spec.md)`, and `oracle_sha256 == report::sha256_hex(oracle.yaml)`. When `--copy-to` is set, require `--confirm-spec-sha256 == spec_sha256`, verify target matches `plan/recast/<key>`, and write only `spec.md` and `oracle.yaml` atomically.
4. **Split contamination scan:** Do not run duplicate STE-100 linting inside `recast.rs` (`cargo xtask docs check` and `srx-lint` own STE-100 inside `sharbh`).
   * **`spec.md`:** Allow `mermaid` fences only (mirror `parse_opening_fence` with trimmed info-string check and `is_closing_fence`). Reject all other fenced blocks and `<pre>` or `<code>` HTML tags. Scan `mermaid` interiors and prose for prompt sentinels (`<system>`, `</system>`, `You are a `, `assistant:`, `{{`, `{%`), `SPDX-License-Identifier:` or `Copyright`, source citations `(?:src|crates|lib|pkg|internal|cmd|app)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+:[0-9]+`, `BiDi` overrides, and credentials or secret residue.
   * **`oracle.yaml`:** Run flat text checks only (zero fenced blocks, `SPDX` or `Copyright`, source citations, `BiDi` overrides, credentials, secret residue, and `<= 64` cases).
5. **Redacted `AdeSpanEvent` and JSON output:** Call `worktree::common_git_dir(repo_path)` and `queue::emit_event(&common, 0, &run_id, event, attribution)` (non-fatal if no Git directory; fallback slug `"recast-invalid"`). Redact `$SRX_ROOM_A_DIR` (`<ROOM_A>`) and Windows `USERPROFILE` (`<HOME>`) alongside `repo` and `$HOME` in `report::redact_local_paths`. Emit `srx.recast.verify/v1` (`schema`, `ok`, `run_id`, `receipt_sha256`, `spec_sha256`, `oracle_sha256`, `copied_to`, `diagnostics[]`) with zero `upstream_sha` or `SharbhLabs` values.

### 5. Thin `Core 7` Door (`.agents/doors/recast.md`) and `/ship <key>` Delegation

Keep `.agents/doors/recast.md` at most `2,200` bytes (`MAX_DOOR_BYTES = 3500`, `manual: true` to disable automatic model invocation). Render across `Core 7` (`13` to `14` doors).

* **`/recast study <owner/repo> --scope "<feature>"` (Room A):** Disable `ecc-memory` and `ck` before start. Call host-installed `labs-sync open`. Read scoped upstream files only. Write `spec.md` and `oracle.yaml` into the bundle directory. Run `labs-sync close --bundle <path>`. Unmount Room A and stop for human review.
* **`/recast verify <bundle-dir> --key <key> --confirm-spec-sha256 <64-hex>` (Room B):** Run `srx-flow recast verify --bundle <bundle-dir> --copy-to plan/recast/<key> --confirm-spec-sha256 <64-hex> --json`. Register `plan/tasks/<key>.md` with `cargo xtask backlog add` (link `plan/recast/<key>/spec.md` and `oracle.yaml`, cite `ExitClass` and [P-06](../principles/empiricism.md) trigger for `Foundation` targets, omit `FORBIDDEN_EXT_KEYS`). Print `Next step: /ship <key>`. Create zero worktrees and zero Rust tests inside `/recast`.

### 6. Reuse Matrix and Glossary Updates

| Category | Module | Role |
| :--- | :--- | :--- |
| Direct in-crate reuse | `tools/srx-flow/src/json.rs` | `parse_json` (duplicate-key-rejecting RFC-8259 parser for `receipt.json`) |
| Direct in-crate reuse | `tools/srx-flow/src/report.rs` | `sha256_hex`, `scan_secret_residue`, and extended `redact_local_paths` |
| Direct in-crate reuse | `tools/srx-flow/src/guard.rs` | `redact_secrets` and `scan_credentials` |
| Direct in-crate reuse | `tools/srx-flow/src/lock.rs` | `read_regular_utf8_capped`, `reject_if_symlink_or_nonfile`, `parse_rfc3339_epoch_secs` |
| Direct in-crate reuse | `tools/srx-flow/src/queue.rs` | `emit_event` (`AdeSpanEvent` log) |
| Direct in-crate reuse | `tools/srx-flow/src/worktree.rs` | `common_git_dir`, `is_bidi_override`, `validate_slug` |
| Cross-repo reference | `crates/srx-lint/src/mask.rs` | Fence parsing pattern mirrored in `recast.rs` with info-string check |
| Cross-repo reference | `tools/srx-dossier/src/refresh.rs` | Hardened Git and bounded command pattern for external `labs-sync` |
| Cross-repo reference | `tools/srx-xtask/src/sha256.rs` | TOCTOU-guarded SHA-256 pattern for external `labs-sync` |

Add `recast`, `Room A`, `Room B`, `Bucket D`, `Bucket N`, `ExitClass`, and `CampaignUsdCap` to `technical_names` in `.srx/ste-glossary.toml` (`srx-lint` reads `technical_names`; `srx-docgen` reads only `banned_terms` and `[[preferred_replacements]]`). Keep `"SharbhLabs"` as the GitHub organization literal distinct from prose `"Sharbh Labs"`.

---

## Alternatives Considered

### Alternative A: Direct Single-Session Code Copy or Port

* **Pros:** Shortest initial effort; one agent reads upstream code and writes Rust directly.
* **Cons:** Collapses Room A/B isolation and violates [design/rewrite.md](./rewrite.md) and [P-01](../principles/cleanroom.md).
* **Reason for Rejection:** Rejected by author: leaks rival source into `Tantrh/sharbh` and weakens clean-room hygiene.

### Alternative B: Permissive-Only Upstream Study Ban

* **Pros:** Simpler license rules that skip copyleft repositories.
* **Cons:** Blocks behavioral study of copyleft tools (`zed`, `git`) with useful observable UX.
* **Reason for Rejection:** Rejected by author: behavioral study without code copying handles permissive and copyleft public OSS safely.

### Alternative C: Unified `srx-flow` Owning `SharbhLabs` URLs and Sync

* **Pros:** One binary handles both Room A checkouts and Room B verification.
* **Cons:** Breaks [design/labs.md](./labs.md) `D3` decoupling and puts `SharbhLabs` URLs into `sharbh`.
* **Reason for Rejection:** Rejected by author: split ownership keeps `labs-sync` external to `Tantrh/sharbh`.

### Alternative D: Writable Migration Forks in `SharbhLabs`

* **Pros:** Stores walkthrough notes beside upstream snapshots.
* **Cons:** Breaks zero-commit fork protection and drifts from upstream branches.
* **Reason for Rejection:** Rejected by author: `SharbhLabs` forks stay zero-commit and read-only.

### Alternative E: Advisory-Only Handoff Without Airlock Checks

* **Pros:** Zero verifier code or receipt schema.
* **Cons:** Misses open Room A mounts, pasted code fences, sentinels, and hash mismatches.
* **Reason for Rejection:** Rejected by author: deterministic `Bucket D` checks catch hygiene defects before `/ship`.

### Alternative F: Phase 1 Authoring Rust `tests/*.rs` and `plan/` Crate Mappings

* **Pros:** Produces test files during the initial walkthrough.
* **Cons:** Bridges Room A and Room B inside one context window and causes `E0425`/`E0433` compile failures.
* **Reason for Rejection:** Rejected by author: Room A writes `spec.md` and `oracle.yaml` only; cold Room B owns crate mapping and tests.

### Alternative G: Ad-Hoc Public Fork Lane in `SharbhLabs`

* **Pros:** Keeps GitHub web search for every one-off target.
* **Cons:** Exceeds [design/labs.md](./labs.md)'s `25`-repository cap, exposes roadmap targets publicly, and triggers asynchronous `202` fork races.
* **Reason for Rejection:** Rejected by author: disposable `$SRX_ROOM_A_DIR/adhoc/` checkouts keep curated forks capped at `25`.

### Alternative H: Standalone `/recast build` Door With Committed `upstream_sha` Receipts

* **Pros:** Single command name across study and build.
* **Cons:** Duplicates `/ship` inside `3,500` bytes and commits proof of access without legal clean-room immunity.
* **Reason for Rejection:** Rejected by author: delegate Room B execution to `/ship <key>` and keep `receipt.json` external.

### Alternative I: `--new-repo` Flag Inside `/recast`

* **Pros:** Scaffolds standalone repositories inside one command.
* **Cons:** Bypasses [ADR-0019](../adr/0019-licensing.md), `ALLOWED_SUBMODULES`, `org-parity-audit.yml`, and the `44-crate freeze`.
* **Reason for Rejection:** Rejected by author: new `Tantrh` repositories require a dedicated ADR outside `/recast`.

### Alternative J: Blanket Zero-Code-Block Markdown Lint

* **Pros:** Rejects every fenced block with minimal code.
* **Cons:** Breaks mandatory `mermaid` diagrams ([AGENTS.md](../AGENTS.md) Section 3) while missing HTML `<pre>` tags.
* **Reason for Rejection:** Rejected by author: allow `mermaid` fences only in `spec.md` and reject `<pre>`/`<code>` tags.

### Alternative K: Stage Bundles Inside `sharbh` (`.srx/runs/`) or Inside `$SRX_ROOM_A_DIR` (`D-RC1`)

* **Pros:** `.srx/runs/` reuses `/hyperplan` paths; `$SRX_ROOM_A_DIR` keeps `upstream_sha` on the unmounted volume.
* **Cons:** Writing inside `.srx/runs/` breaks Layer 1 separation; unmounted receipts block automated Room B checks.
* **Reason for Rejection:** Rejected by author: `~/.local/state/srx/recast/<run-id>/` (`0700`) keeps both directories clean.

### Alternative L: Ship `k=8` Pre-Unmount Token-Shingle Scan at `v0.0.1` (`D-RC2`)

* **Pros:** Flags fence-stripped prose copied from rival comments before unmount.
* **Cons:** Adds tokenizer and allowlist complexity to zero-dependency `labs-sync`.
* **Reason for Rejection:** Rejected by author: defer to `Future Improvements`.

### Alternative M: Custom YAML Receipt Parser, `--promote-corpus`, and Bare-Clone Fallback

* **Pros:** Keeps YAML for receipts, automates rare promotions, and inspects truncated trees locally.
* **Cons:** Reinvents `tools/srx-flow/src/json.rs::parse_json`, breaks `design/labs.md` `D3` 3-command scope, and clones unverified repositories before license approval.
* **Reason for Rejection:** Rejected during Stage 8 Zoom-Out triage: use `receipt.json`, keep `labs-sync` to `3` commands, and fail closed on `truncated: true`.

---

## Non-Functional Requirements

### Security and Privacy

* **Host permissions:** Store bundles under `~/.local/state/srx/recast/<run-id>/` with mode `0700` (files `0600`). Check non-symlink status on every read and write.
* **Zero `SharbhLabs` leakage into `sharbh`:** `tools/srx-flow/src/recast.rs`, `.agents/doors/recast.md`, `plan/recast/<key>/`, and `plan/tasks/<key>.md` hold zero `SharbhLabs` URLs or copyleft `upstream_sha` values.
* **Secret and path redaction (`K-INV-12`):** Pass all `AdeSpanEvent` entries, stderr text, and JSON output through `guard::redact_secrets` and extended `report::redact_local_paths` (redacting `repo`, `$HOME`, Windows `USERPROFILE`, and `$SRX_ROOM_A_DIR`).

### Performance and Quotas

* **Bounded inputs and API calls:** `labs-sync open` limits license checks to `16` blobs (`<= 256 KiB` each) and checks `GET /rate_limit` before fetching blobs. `recast verify` enforces `MAX_SPEC_BYTES = 65_536`, `MAX_ORACLE_BYTES = 65_536`, `MAX_RECEIPT_BYTES = 16_384`, and `MAX_ORACLE_CASES = 64`. Splitting `/scout` upgrades out of `/recast` helps keep runs under the `$50` `CampaignUsdCap`.
* **Disk hygiene:** Ad-hoc checkouts use `--depth 1 --no-tags` with `GIT_LFS_SKIP_SMUDGE=1`, and `labs-sync close` deletes them.
* **Latency requirement:** `srx-flow recast verify` runs offline with zero network calls and must complete in under `250 ms` on local storage for bundles up to `160 KiB`.

### Rollout, Backward Compatibility, and Rollback

* **Independent Stage 2 rollout:** Stage 2 (`tools/srx-flow/src/recast.rs`, `report.rs`, `.agents/doors/recast.md`) lands independently of [design/labs.md](./labs.md) Stage 1 and `mandrh` `.gitmodules`.
* **Door parity:** Adding `/recast` moves canonical doors from `13` to `14` with zero behavior change to existing doors. Run `cargo xtask flow agents render` and `cargo xtask flow agents check`.
* **Rollback:** Remove `.agents/doors/recast.md` and `tools/srx-flow/src/recast.rs`, re-render `Core 7` files, and delete local bundles under `~/.local/state/srx/recast/`.

---

## Risks and Limits

### STRIDE Threat Model

| Category | Threat | Mitigation |
| :--- | :--- | :--- |
| **Spoofing / Tampering** | Local agent edits `spec.md`, `oracle.yaml`, or `receipt.json` before Room B. | `labs-sync close` writes `receipt.json` solely; `recast verify` checks `spec_sha256`, `oracle_sha256`, and `--confirm-spec-sha256` on copy. |
| **Tampering** | Pasted rival code or prompts enter `spec.md` or `oracle.yaml`. | Split scanner enforces `mermaid`-only fences, rejects `<pre>`/`<code>`, sentinels, `SPDX`/`Copyright`, citations, `BiDi`, and secrets. |
| **Information Disclosure** | Raw `$HOME` or `$SRX_ROOM_A_DIR` leaks into `events.jsonl` or `receipt.json` enters Git. | Extended `redact_local_paths` scrubs paths; `--copy-to` writes only `spec.md` and `oracle.yaml` to `plan/recast/<key>/`. |
| **Denial of Service** | Monorepo with hundreds of license blobs exhausts GitHub quota or memory. | Fail closed (exit `2`) on `truncated: true`, `> 16` blobs, or blobs `> 256 KiB`; check `GET /rate_limit` first. |
| **Elevation of Privilege** | Upstream Git hooks, symlinks, or submodules run during ad-hoc checkout. | Reuse hardened Git flags from [design/labs.md](./labs.md) Section 3.3 and read-only bits. |

### Failure Modes and Effects Analysis (FMEA)

| Failure Mode | Impact | Mitigation |
| :--- | :--- | :--- |
| Non-unlinked `.labs-sync.lock` remains on plain directory | Permanent Room B denial if checked by existence | Probe lock with non-blocking `File::try_lock()` only. |
| Custom Room A path with unset `$SRX_ROOM_A_DIR` | Mount probe misses open custom directory | Accept explicit `--room-a-dir <path>` and document it in `recast.md`. |
| Same-operator or shared-LLM memorization | Residual similarity risk without legal clean-room immunity | Disclose boundary in `Overview`; enforce human review before `/ship`. |
| `cargo xtask flow` masks exit code `2` as `1` | Scripts misclassify denial as IO error | Invoke `srx-flow recast verify` directly when checking exit code `2`. |
| Trees API returns `truncated: true` on large monorepo | Automated ad-hoc intake stops | Fail closed (exit `2`); handle rare monorepos manually through [design/labs.md](./labs.md). |

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Fail-safe defaults justify fail-closed `Bucket D` checks, exit code `2` denials, and owner-only bundle permissions. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Capability isolation supports separating untrusted Room A inputs from Room B implementation sessions through `receipt.json`. |
| [`2503.13657v3`](https://arxiv.org/abs/2503.13657v3) | `threat` | [orchestration](../research/orchestration.md) | Multi-agent failure modes justify splitting `/recast` study, verification, `/scout`, and `/ship <key>` handoffs. |

---

## Additional Resources

* [Room A Reference Corpus](./labs.md) — `SharbhLabs` lockdown, `manifest.yaml`, hardened Git flags, and SHA-256 framing.
* [Clean-Room Rewrite Boundary](./rewrite.md) — `Zone 2` ban, `ExitClass` taxonomy, and `.srx/ratchet.toml` ADR removal gate.
* [Sovereignty Defense](./sovereignty.md) — Section 3.1 clean-room legal boundary, `Apache-2.0`, `DCO` 1.1, and `REUSE.toml`.
* [Parallel Workflows](./workflows.md) — `Core 7` agent doors, worktree ownership, and Refinery `/land`.
* [Unified `/fix` Workflow](./fix.md) — `srx-flow` architecture and `AdeSpanEvent` reuse.
* [P-01 Clean-Room](../principles/cleanroom.md), [P-06 Empiricism](../principles/empiricism.md), [Kernel Spec](../specs/kernel.md), and [Workspace Rules](../AGENTS.md).

---

## Future Improvements

* **Pre-unmount `k=8` token-shingle scan (`D-RC2`):** Add a bounded (`<= 32 MiB`) tokenizer inside `labs-sync close` to flag fence-stripped prose snippets before unmount.
* **Kernel read-deny sandbox:** Wrap Room B agent sessions in macOS Seatbelt or `srx-sandbox` profiles that deny `file-read*` on Room A paths.
* **APFS `.sparsebundle` compaction:** Run `hdiutil compact` after unmount on macOS to reclaim image blocks.
* **Cold completeness review:** Run an optional zero-Room-A Goldfish pass on `(spec.md, oracle.yaml)` before human approval.

---

## Detailed Implementation Plan

Stage 2 (`Tantrh/sharbh`) lands independently of `Tantrh` cleanup and `mandrh` `.gitmodules` updates (`D-RC3`). Use worktree `~/Knowledge/worktrees/sharbh-recast` for Stage 2 edits.

### Target Files to Create or Modify

#### Stage 1 — External `SharbhLabs/corpus` (3-Command `labs-sync` Extension)

1. **`SharbhLabs/corpus/crates/labs-sync/src/lib.rs` (Create)**
   * **Scope:** Library root for unit and integration tests.
   * **Changes:** Export existing modules plus `pub mod adhoc;`.

2. **`SharbhLabs/corpus/crates/labs-sync/src/adhoc.rs` (Create)**
   * **Scope:** Pure-Rust zero-dependency ad-hoc intake module (`#![forbid(unsafe_code)]`).
   * **Changes:** Pin `--ref` to 40-hex `upstream_sha`. Check Trees API at `upstream_sha`. Reject `truncated: true`, `> 16` blobs, and blobs `> 262,144` bytes. Check `GET /rate_limit` (`remaining >= matched_blobs + 50`). Classify `LICENSE*`, `COPYING*`, `UNLICENSE*`, `NOTICE*`, `LICENSES/**`, `EULA*`, `COMMERCIAL*`, and `PATENTS*` blobs. Refuse excluded licenses and unapproved `NOASSERTION`. Fetch detached `HEAD` with `git init` and `git fetch --depth 1 --no-tags origin <upstream_sha>`. Initialize `0700` bundle `<run-id>` = `<slug>-<utc-yyyymmdd>-<short-sha8>`. Write canonical `receipt.json` (`0600`) on `close`.

3. **`SharbhLabs/corpus/crates/labs-sync/src/{main.rs,github.rs,git.rs}` and `tests/adhoc_tests.rs` (Modify / Create)**
   * **Scope:** CLI dispatch and tests (`open`, `close`, `sync` only).
   * **Changes:** Accept `<owner/repo>` plus `--ref`, `--approve-spdx`, `--bundle-dir`, and `--json` on `open`. Add `close --bundle <path> [--json]`. Do not add `--promote-corpus` or `--prune-bundles`. Add tests for truncation, blob cap, `NOASSERTION`, SHA fetch, and `receipt.json` creation.

#### Stage 2 — `Tantrh/sharbh` (`srx-flow`, Door, Tests, and Documents)

4. **`.srx/ste-glossary.toml` (Modify)**
   * **Scope:** Project glossary (read by `srx-lint`; `srx-docgen` reads only `banned_terms` and `[[preferred_replacements]]`).
   * **Changes:** Add `recast`, `Room A`, `Room B`, `Bucket D`, `Bucket N`, and `CampaignUsdCap` to `technical_names` (`ExitClass` is already present).

5. **`tools/srx-flow/src/report.rs` (Modify)**
   * **Scope:** Local path redaction helper.
   * **Changes:** Extend `redact_local_paths` (via pure `redact_local_paths_with`) to scrub `$SRX_ROOM_A_DIR` to `<ROOM_A>` and Windows `USERPROFILE` to `<HOME>`.

6. **`tools/srx-flow/src/recast.rs` (Create)**
   * **Scope:** Offline Room B verifier (inherits crate lints from `tools/srx-flow/Cargo.toml`).
   * **Changes:** Export `verify_recast(...) -> Result<RecastVerifyReport, RecastVerifyError>` mapping to exit codes `0`, `1`, and `2`. Enforce `MAX_SPEC_BYTES = 65_536`, `MAX_ORACLE_BYTES = 65_536`, `MAX_RECEIPT_BYTES = 16_384`, and `MAX_ORACLE_CASES = 64`. Check Unix `0700` directory and `0600` file modes. Probe `$SRX_ROOM_A_DIR`, `--room-a-dir`, `~/Knowledge/room-a`, and macOS `/Volumes/RoomA*` with `stat` device IDs (Unix) or reparse points (Windows) and `File::try_lock()` on `.labs-sync.lock`. Parse `receipt.json` with `json::parse_json` and verify raw hashes with `report::sha256_hex`. Scan `spec.md` with `mermaid`-only fences (mirror `parse_opening_fence` info-string logic and `is_closing_fence` from `crates/srx-lint/src/mask.rs`). Reject `<pre>` and `<code>` tags. Reject prompt sentinels, license headers, and source citations. Reject `BiDi` overrides with `worktree::is_bidi_override`. Reject credentials with `guard::scan_credentials` and `report::scan_secret_residue`. Run flat text checks on `oracle.yaml`. Copy only verified `spec.md` and `oracle.yaml` to `plan/recast/<key>/` when `--copy-to` and `--confirm-spec-sha256` match. Emit redacted `AdeSpanEvent` entries through `worktree::common_git_dir` and `queue::emit_event` (non-fatal if no Git directory; fallback slug `"recast-invalid"`).

7. **`tools/srx-flow/src/lib.rs` and `tools/srx-flow/src/main.rs` (Modify)**
   * **Scope:** Library export and CLI dispatch.
   * **Changes:** Export `pub mod recast;`. Register `srx-flow recast verify` flags and map exit codes `0`, `1`, and `2`. Update `print_help()` in ASD-STE100 style.

8. **`tools/srx-flow/tests/integration.rs` (Modify)**
   * **Scope:** Dedicated `recast` integration and CLI exit-code test suite.
   * **Changes:** Leave the synthetic 12-door fixture `flw_swm_01_twelve_doors_disable_model_invocation_and_hook_guard` intact. Add positive and negative tests for `verify_recast`, including valid 4-space `oracle.yaml`, `File::try_lock()`, `receipt.json` mismatch, fence bypasses, `$SRX_ROOM_A_DIR` redaction, and direct `srx-flow` binary exit codes `0`, `1`, and `2`.

9. **`.agents/doors/recast.md` and rendered `Core 7` files (Create / Render)**
   * **Scope:** Canonical door (`<= 2,200` bytes, `manual: true`) and generated runtime files.
   * **Changes:** Route `study` and `verify` modes. End `verify` at `plan/tasks/<key>.md` and print `Next step: /ship <key>`. Run `cargo xtask flow agents render`.

10. **`CONTRIBUTING.md`, `design/workflows.md`, `design/labs.md`, and `design/rewrite.md` (Modify)**
    * **Scope:** Door count and scope-split alignment.
    * **Changes:** Update door counts from `13` to `14` in `CONTRIBUTING.md` and add `/recast` to `design/workflows.md`. Add `./recast.md` rows to `### Document Scope Split` in `design/labs.md` and `design/rewrite.md`.

### Verification Plan

* **Stage 1 (`SharbhLabs/corpus`):** Run `cargo test --manifest-path "$SRX_ROOM_A_DIR/corpus/Cargo.toml"`. Run `cargo clippy --manifest-path "$SRX_ROOM_A_DIR/corpus/Cargo.toml" --all-targets -- -D warnings`.
* **Stage 2 (`Tantrh/sharbh`):**
  * Run `cargo fmt --manifest-path tools/srx-flow/Cargo.toml -- --check`.
  * Run `cargo clippy --manifest-path tools/srx-flow/Cargo.toml --all-targets -- -D warnings`.
  * Run `cargo test --manifest-path tools/srx-flow/Cargo.toml`.
  * Rebuild `~/.local/bin/srx-flow` with `cargo install --path tools/srx-flow --locked --force --root ~/.local`.
  * Run `cargo xtask flow agents render && cargo xtask flow agents check`.
  * Run `cargo xtask validate` and `cargo xtask docs check`.
  * Confirm `rg -n "SharbhLabs" tools/srx-flow/src/ .agents/doors/recast.md` returns zero matches.
* **End-to-End Check (Passed 2027-01-02):** Ran `labs-sync open seanmonstar/try-lock --bundle-dir <tmp> --json` (detached `HEAD`, `MIT`, `0700` bundle, `0600` `.intake.json`), wrote clean `spec.md` and `oracle.yaml`, ran `labs-sync close --bundle <tmp> --json` (`removed_checkout: true`, `0600` `receipt.json`), verified `srx-flow recast verify --copy-to plan/recast/smoke --confirm-spec-sha256 <64-hex> --json` exited `0` (omitting `receipt.json` and `upstream_sha`), and verified adding a `rust` fence exited `2` (`RECAST:RECEIPT_MISMATCH`, `RECAST:CODE_BLOCK`).

---

## EGM Review Ledger

### Pass 1 — Brainstorm (7 Separate Subagents)

| Reviewer | Subagent ID | Status | Key Findings Resolved |
| :--- | :--- | :--- | :--- |
| `egm-design` | `d23e9245` | `ran` | Removed Room A Rust tests, committed `upstream_sha`, and `--new-repo`; added license-gate guards. |
| `egm-codebase-details` | `0ef1bcb3` | `ran` | Mapped `design/labs.md` `D3` conflict, `12`-door drift, `mask.rs` behavior, and `AdeSpanEvent` reuse. |
| `egm-zoom-out` | `826d7d0f` | `ran` | Cut Phase 2 duplication by delegating Room B build, `EGM`, and `/land` to `/ship <key>`. |
| `egm-comprehension` | `bd20244c` | `ran` | Split `study` and `verify` modes; added MCP memory rule and door routing clarity. |
| `egm-implementation-readiness` | `85f14c42` | `ran` | Resolved unset-variable probe, Red-Compile risk, and `NOASSERTION` handling. |
| `egm-structural` | `997909c1` | `ran` | Routed document to `design/recast.md` with scope split and `12` to `13` door updates. |
| `egm-inventive-catalyst` | `9e8dbd98` | `ran` | Proposed `oracle.yaml` and disposable `adhoc/` checkouts; `token-shingle scan` and `cold completeness gate` deferred to `Future Improvements`. |

### Pass 2 — Formal 5-Stage `/egm-review` (10 Separate Subagents)

* **Stages 5–9 completed (`0` failed reviewers):** `bff6f2ff`, `9f97c166`, `4ac7cae8`, `932bf43d`, `fe6a51ca`, `914c11da`, `6aeac68c`, `fe5e095e`, `a52f9305`, `5ab82189`.
* **Resolutions applied (`27/27`):** `10` Blockers (`B-01`–`B-10`), `10` Majors (`M-01`–`M-10`), and `7` Nits (`N-01`–`N-07`). Key updates: replaced `receipt.yaml` and custom YAML parser with `receipt.json` (`json::parse_json`), removed phantom `design/rewrite.md` tuple, kept `labs-sync` to 3 commands (`open`, `close`, `sync`), fixed `.labs-sync.lock` to `File::try_lock()`, split `spec.md` and `oracle.yaml` scanners, fixed `plan/recast/<key>/` handoff to `/ship <key>`, added `## Risks and Limits` (`STRIDE`/`FMEA`) and `## Terminology`, dropped unreachable `exit 3`, extended `report::redact_local_paths` for `$SRX_ROOM_A_DIR`, decoupled Stage 2 from `Tantrh`/`mandrh`, and cleaned ASD-STE100 prose.

---

*Drafted with EGM*
