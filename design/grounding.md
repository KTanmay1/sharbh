# Sharbh Reply Grounding, Typed Presentations, Condition Restarts, and Mandatory Tool Why

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Draft
* **Date:** `2027-01-01`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Proposed ADR:** `adr/0058-grounding.md` (after `adr/0057-html.md` and review)
* **References:** [Design Index](./README.md) | [Desktop Workbench](./workbench.md) | [Code Mode v0.2.0](./codemode.md) | [Outliner Core](./outliner.md) | [Modular Apps](./apps.md) | [LispM Dossier](../dossiers/lispm/README.md) | [Core Principles](../principles/README.md) | [ADR-0019: Licensing](../adr/0019-licensing.md) | [ADR-0029: PTC](../adr/0029-ptc.md)

---

## Overview

This RFC specifies four clean-room `Apache-2.0` capabilities distilled from the LispM audit ([dossiers/lispm/README.md](../dossiers/lispm/README.md)). LispM uses `AGPL-3.0-or-later`, so Sharbh copies zero source code, prompts, templates, or schemas.

The four pillars stay inside the frozen `44`-crate `Track A` workspace (`0` new crates). They spend `0` primary `CapFlags` bits by registering `EXT_CAP_GROUNDING_V1 = "grounding_v1"` inside `EXT_TAG_CAP_EXT_V2`. They allocate six reserved opcodes (`0x0384..=0x0389`) and add `KERNEL_V28_DDL` after `KERNEL_V27_DDL`. `srx-audit.db` stays frozen at `user_version = 1` using `"srx_grounding_v1"` `ext_jcs` payloads (`<= 2,048` bytes).

`crates/srx-mcp` already ships live MCP tool schema pinning (`--pin`, `expected_tool_fingerprint`, and `rug_pull_blocked`). This RFC therefore targets only the four unbuilt gaps below:

1. **Render-time reply grounding** (`CMD_REPLY_GROUND_CHECK`, `0x0384`)
2. **Data-only typed presentations, whole-agent inspector, and wire request view** (`CMD_AGENT_INSPECT` `0x0385`, `CMD_SESSION_SHOW_REQUEST` `0x0389`)
3. **Typed condition/restart turn recovery and memoized PTC replay** (`0x0386..=0x0388`)
4. **Mandatory `why` justification on mutating and exec tool schemas**

---

## Glossary and Invariants

| Term or ID | Definition |
| :--- | :--- |
| `GroundingFinding` | Structured diagnostic attached to one candidate reference in a sealed assistant Markdown block. |
| `PresentationSpan` | Closed, data-only typed tag attached to rendered chat or trace text (`INV-SURF-02`). |
| `SrxRefUri` | Existing validated `srx-ref://` internal jump URI in `crates/srx-kit/src/ref_uri.rs`. |
| `AgentInspectorSnapshot` | Read-only snapshot of policy ceiling, active leases, wait edges, pending approvals, and touched files. |
| `TurnCondition` | Persisted structured pause state recorded when a turn stops on a non-approval condition. |
| `RestartOption` | Closed enum of operator-selectable recovery actions offered for a `TurnCondition`. |
| `PtcMemoLog` | Append-only record of deterministic read-only tool outputs used to replay pure PTC scripts. |
| `ToolWhy` | Required single-line, secret-scrubbed justification string (`1..=240` bytes) on mutating or exec calls. |
| `Zone-0` (`VER-SURF-27`) | Opaque, `Esc`-immune `SafetyCapsule` approval layer pinned above all drawers and overlays. |
| `INV-SURF-02` | Rule banning untrusted HTML, CSS, scripts, or executable text properties in UI surfaces. |
| `INV-SURF-10` | Rule locking `--kiosk-tv` to read-only status tiles with zero mutations. |
| `K-INV-12` | Rule requiring `LinearSecretMatcher` scrubbing before persistence, indexing, display, or audit writes. |
| `Bucket D` / `Bucket N` | Deterministic checks versus probabilistic LLM output (`P-04`: `Bucket N` never overrides `Bucket D`). |

---

## The Problem

Four concrete gaps weaken trust, inspectability, and recovery across Sharbh agent sessions today:

1. **Unverified citations in assistant replies:** Sealed Markdown blocks render hallucinated file paths, symbols, arities, and CLI flags with the same visual style as real code. Developers discover broken references only after switching editors or running commands.
2. **String-bound chat rendering and fragmented agent state:** `SrxRefUri` validates internal jumps, yet rendered chat and trace spans lack closed object identity. Operators and peer agents also lack one read-only whole-agent inspector or scrubbed next-turn wire payload view.
3. **Binary fail-or-approve turn recovery:** Non-approval failures (worktree drift, rate limits, `Bucket D` test failures, merge conflicts) either abort the turn or trigger blind retries. In PTC `Code Mode`, `srx-ptc-ckpt-v1` seals up to `16 MiB` of VM heap even for pure read-only scripts or across `srxd` upgrades.
4. **Missing atomic intent explanation on risky tool calls:** `Zone-0` `SafetyCapsule` approvals show raw diffs or shell commands without a required one-line `why` justification. Auditors must reconstruct intent from long surrounding transcripts.

---

## Goals

* **Zero-LLM reply grounding:** Verify cited paths, symbols, arities, and flags in `<= 25 ms` per sealed Markdown block using `srx-index`.
* **Data-only typed presentations:** Attach bounded `PresentationSpan` values (`<= 1 KiB`, BiDi/ANSI stripped) across all six surfaces with zero executable properties (`INV-SURF-02`).
* **Unified read-only inspection:** Ship `AgentInspectorSnapshot` (`srx inspect` and `Cedar`-gated `inspect_agent`) and scrubbed `CMD_SESSION_SHOW_REQUEST` wire inspection.
* **Structured condition/restart recovery:** Persist `TurnCondition` and closed `RestartOption` choices in `KERNEL_V28_DDL` without widening `Cedar` authority.
* **Lightweight memoized PTC replay:** Replay pure read-only PTC scripts from `ptc_memo_log` across approvals and `srxd` upgrades without `16 MiB` heap snapshots.
* **Mandatory scrubbed `why` field:** Reject `LocalMutation`, `ExternalMutation`, `Shell`, and `Exec` tool calls missing a valid `why` (`1..=240` bytes) before `Cedar` dispatch.
* **Frozen boundaries:** Add `0` crates (`44` frozen), spend `0` primary `CapFlags` bits, and keep `srx-audit.db` at `user_version = 1`.

## Non-Goals

* No LLM-based hallucination grader (`Bucket N` never replaces or overrides `Bucket D` checks).
* No executable text properties, in-process Lisp/JS evaluation, or untrusted markup rendering inside `srx-ui`, `srx-tui`, `srx-web`, or `srx-mobile`.
* No policy widening from `why` text or `RestartOption` choices; `Cedar` remains the single policy authority (`P-02`).
* No automatic retry of `ActionRisk::ExternalMutation` calls without explicit human approval (`P-03`).
* No `AGPL-3.0-or-later` code, template, prompt, or schema reuse from LispM (`ADR-0019`).
* No mutation controls on `--kiosk-tv` (`INV-SURF-10`) and no browser storage in `srx-web` (`FF-185`).

## Open Questions

* **`OQ-GRD-1` (CLI flag manifest source):** Should `UnknownFlag` read only a build-time static flag manifest for `AirgapLocal` zero-exec safety, or allow opt-in cached `--help` probes? Default proposal: static manifest only.
* **`OQ-GRD-2` (`PtcMemoLog` bounds):** Confirm default caps of `64` memoized read-only calls and `4 MiB` total cached output bytes per replayable PTC run.
* **`OQ-GRD-3` (Retry feedback injection):** Should `srx-agent` attach `GroundingFinding` summaries automatically on explicit user retry, or require an explicit opt-in toggle?

---

## Critical User Journeys (CUJs)

### CUJ 1: Inline Reply Grounding Check

* **Given:** A developer views a completed assistant reply citing `crates/srx-kit/src/ref_uri.rs:42`, `SrxRefUri::parse`, and `srx foo --bogus`.
* **When:** The Markdown block seals and triggers `CMD_REPLY_GROUND_CHECK` (`0x0384`).
* **Then:** `srx-index` checks candidates read-only within `25 ms`. Valid items stay quiet; `srx foo --bogus` receives an inline `UnknownFlag` marker. Unindexed external paths emit `Unverified`, never a false error (`P-04`).

### CUJ 2: Typed Presentation Action and Agent Inspection

* **Given:** A timeline displays a `PresentationSpan` for a peer agent ID, a `CAS` digest, and a `file:line` citation.
* **When:** The operator presses `RET` or clicks the span, or runs `srx inspect <session>`.
* **Then:** Sharbh dispatches by closed enum variant (`SrxRefUri` validation, zero arbitrary exec). `AgentInspectorSnapshot` displays policy ceiling, `TrustRank`, active leases, wait edges, pending approvals, and touched files.

### CUJ 3: Condition/Restart Recovery and Memoized PTC Replay

* **Given:** A pure read-only `ptc-js/v1` script pauses for approval, or a turn hits `WorktreeDrift` or `VerificationFailed`.
* **When:** The operator selects `CompactAndRetry`, `RetryWithBackoff`, or approves the paused PTC script after an `srxd` restart.
* **Then:** `srxd` records the condition in `turn_conditions`, replays the pure script against `ptc_memo_log` without unsealing a `16 MiB` heap snapshot, and requires a signed `ApprovalReceipt` for any `Tier-3` action.

### CUJ 4: Mandatory `why` in `SafetyCapsule` and Wire Inspection

* **Given:** An agent invokes a `LocalMutation` or `Shell` tool call.
* **When:** The call omits `why` or provides a valid single-line `why`, and the operator opens `srx show-request <session>`.
* **Then:** Missing `why` fails schema validation before `Cedar` dispatch. Valid `why` is BiDi/ANSI stripped, secret-scrubbed (`K-INV-12`), displayed in `Zone-0` `SafetyCapsule`, and logged in `"srx_grounding_v1"`. `srx show-request` prints the scrubbed wire request (`CAS` ref above `48 KiB`).

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    Model["Assistant Reply or Tool Call"] --> Parse["srx-kit Grounding Parser and ToolWhy Check"]
    Parse -->|"0x0384 Ground Check"| Index["Lazy srx-index (OsFs, SCIP, Flag Manifest)"]
    Parse -->|"0x0385 / 0x0389"| Daemon["srxd Inspector and Scrubbed Wire View"]
    Model -->|"Non-Approval Halt"| Cond["KERNEL_V28 turn_conditions and Restarts"]
    Cond -->|"0x0388 Pure Replay"| Memo["ptc_memo_log (Read-Only Memo Replay)"]
    Cond -->|"Mutating PTC"| Ckpt["srx-ptc-ckpt-v1 + LIFO Rollback"]
    Parse -->|"Zone-0 SafetyCapsule"| Surfaces["6 Surfaces (Desktop, TUI, Web, Mobile, CLI, TV)"]
```

### 1. Render-Time Reply Grounding (`CMD_REPLY_GROUND_CHECK`, `0x0384`)

* **Pure extractor (`crates/srx-kit/src/grounding.rs`):** `#![forbid(unsafe_code)]`, `wasm32`-clean parser scans each sealed Markdown block for up to `128` candidate tokens. Sources include backticked identifiers, `file:line` spans, and fenced code paths.
* **Read-only checker (`crates/srx-index/src/grounding.rs`):** `srxd` dispatches one batched request to lazy `srx-index` (`< 30 MiB` idle RSS). Path checks use confined `OsFs` non-symlink resolution. Symbol and arity checks query existing SCIP and `tree-sitter` tables. Flag checks consult a generated static CLI manifest (`OQ-GRD-1`).
* **Output contract:** Returns `Vec<GroundingFinding>` with fields `span`, `kind` (`MissingPath`, `UndefinedSymbol`, `SignatureMismatch`, `UnknownFlag`, `Unverified`), and sanitized `detail`. Unindexed repositories or absent symbols return `Unverified` rather than false failures (`P-04`).
* **Budget:** Hard `25 ms` soft-timeout per block; timed-out candidates downgrade cleanly to `Unverified`.

### 2. Data-Only Typed Presentations and Whole-Agent Inspector (`0x0385`, `0x0389`)

* **Presentation enum (`crates/srx-kit/src/presentation.rs`):** Extends `SrxRefUri` (`crates/srx-kit/src/ref_uri.rs`) with a closed `PresentationSpan` enum:
  * `FileSpan { worktree_id, rel_path, line, col }`
  * `SymbolRef { lang, qualified_name }`
  * `CasDigest { digest }`
  * `AgentId { session_id }`
  * `ToolCallId { session_id, call_id }`
  * `PolicyReceipt { receipt_id }`
* **Sanitization (`INV-SURF-02`):** Caps serialized tags at `1,024` bytes, strips ANSI/BiDi controls, and forbids arbitrary commands, URLs, or executable callbacks.
* **Agent inspector (`CMD_AGENT_INSPECT`, `0x0385`):** Returns `AgentInspectorSnapshot`: active role, policy ceiling, `TrustRank`, active leases, pending `SafetyCapsule` calls, wait-graph edges (descendants plus active waits), touched file digests, and pinned tool catalog digest. Exposed via `srx inspect <session>` and a read-only `Cedar`-gated `inspect_agent` peer tool.
* **Wire request view (`CMD_SESSION_SHOW_REQUEST`, `0x0389`):** Returns the exact next-turn provider request scrubbed by `LinearSecretMatcher` (`K-INV-12`). Payloads above `48 KiB` spill to `CAS` and return a digest handle.

### 3. Condition/Restart Turn Recovery and Memoized PTC Replay (`0x0386..=0x0388`)

* **Condition model:** Closed `TurnCondition` enum covers `WorktreeDrift`, `RateLimited`, `VerificationFailed`, `MergeConflict`, `PolicyBlocked`, and `BudgetThreshold`.
* **Restart model:** Closed `RestartOption` enum covers `RetryWithBackoff`, `SubstituteValue`, `CompactAndRetry`, `SkipToolCall`, `SwitchModel`, and `AbortTurn`. Each condition offers only valid safe options; `PolicyBlocked` never offers a bypass option.
* **RPC opcodes:**
  * `CMD_TURN_CONDITION_LIST` (`0x0386`) — Lists active and recent conditions for a session or workspace.
  * `CMD_TURN_RESTART_INVOKE` (`0x0387`) — Executes one operator-selected restart (signed `ApprovalReceipt` required for `Tier-3` resumptions).
  * `CMD_PTC_REPLAY_RUN` (`0x0388`) — Starts or resumes a pure read-only PTC script in `PtcReplayMode::MemoizedReplay`.
* **Memoized replay vs. heap snapshots:** `PtcReplayMode::MemoizedReplay` records each read-only tool call key `(tool_name, args_blake3, workspace_head_oid)` and output digest inside `ptc_memo_log` (`CAS`-backed when large). On resume or `srxd` upgrade, the VM re-executes pure script logic from step `0` and replays recorded results without loading a `16 MiB` `srx-ptc-ckpt-v1` heap. Mutating PTC scripts continue to use `srx-ptc-ckpt-v1` plus LIFO pre-image rollback ([codemode.md](./codemode.md)).
* **Additive schema (`KERNEL_V28_DDL` in `crates/srx-store/src/ddl.rs`):**

```sql
CREATE TABLE turn_conditions (
    condition_id BLOB PRIMARY KEY CHECK (length(condition_id) = 16),
    session_id   BLOB NOT NULL CHECK (length(session_id) = 16),
    turn_seq     INTEGER NOT NULL CHECK (turn_seq >= 0),
    kind         TEXT NOT NULL CHECK (kind IN (
        'WorktreeDrift','RateLimited','VerificationFailed',
        'MergeConflict','PolicyBlocked','BudgetThreshold'
    )),
    detail_redacted TEXT NOT NULL CHECK (length(detail_redacted) <= 512),
    allowed_restarts_mask INTEGER NOT NULL CHECK (allowed_restarts_mask >= 0),
    state        TEXT NOT NULL CHECK (state IN ('Waiting','Resolved','Aborted')),
    chosen_restart TEXT NULL,
    created_ns   INTEGER NOT NULL,
    resolved_ns  INTEGER NULL
) STRICT;

CREATE TABLE ptc_memo_log (
    exec_id            INTEGER NOT NULL CHECK (exec_id >= 0),
    call_seq           INTEGER NOT NULL CHECK (call_seq >= 0),
    tool_name          TEXT NOT NULL CHECK (length(tool_name) <= 128),
    args_blake3        BLOB NOT NULL CHECK (length(args_blake3) = 32),
    workspace_head_oid BLOB NOT NULL CHECK (length(workspace_head_oid) = 32),
    output_cas_digest  BLOB NOT NULL CHECK (length(output_cas_digest) = 32),
    output_byte_len    INTEGER NOT NULL CHECK (output_byte_len >= 0),
    ok                 INTEGER NOT NULL CHECK (ok IN (0, 1)),
    PRIMARY KEY (exec_id, call_seq)
) STRICT;
```

### 4. Mandatory `why` Justification on Mutating and Exec Tools

* **Schema rule (`crates/srx-agent/src/types.rs`):** Any tool with `ActionRisk` in `{LocalMutation, ExternalMutation, Shell, Exec}` requires a top-level `why` string property.
* **Validation bounds:** Length `1..=240` UTF-8 bytes, single line (CR/LF rejected), ANSI and BiDi stripped, and scrubbed through `LinearSecretMatcher` (`K-INV-12`). Missing or invalid `why` fails schema validation before `Cedar` dispatch and returns a structured error to the model.
* **UI and audit surface:** `Zone-0` `SafetyCapsule` renders the scrubbed `why` line immediately above the diff or command preview (`VER-SURF-27`). `srx-kernel` appends the scrubbed text inside `"srx_grounding_v1"` `ext_jcs` (`<= 2,048` bytes) in `srx-audit.db` (`user_version = 1` frozen).
* **Policy invariance:** `Cedar` policy evaluation never reads `why` prose to grant, widen, or downgrade approvals.

---

## Six-Surface Parity and Resource Budgets

| Surface | Grounding | Presentations & Inspector | Condition Restarts | Tool `why` | Target Budget |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Desktop (`srx-ui`)** | Inline underline + hover card | Click / `RET` dispatch + drawer | Inline action strip | `SafetyCapsule` line | `<= 180 MiB` PSS, `Dormant0Hz` |
| **TUI (`srx-tui`)** | Styled span + `C-h` detail | Keyboard jump + modal inspect | Numbered restart picker | Approval box line | `< 30 MiB` RSS, `80x24` min |
| **Web (`srx-web`)** | Static SSR marker | `srx-ref://` links + inspect view | Authorized action form | Approval card line | `0 B` browser storage (`FF-185`) |
| **Mobile (`srx-mobile`)** | Compact badge | Read-only inspect sheet | Tap restart button | Capsule summary | Frozen 8-symbol C-ABI (`FF-186`) |
| **CLI (`srx`)** | `srx ground <session>` | `srx inspect` / `srx show-request` | `srx restart <id> <opt>` | Shown in JSON/text | `< 50 MiB` `srxd` idle |
| **TV (`--kiosk-tv`)** | Count badge only | Read-only summary | Status pill only | Hidden | `INV-SURF-10` read-only |

---

## Security, Threat Model, and Invariants

* **Spoofed presentation targets (`INV-SURF-02`):** `PresentationSpan` carries only closed data enums validated by `SrxRefUri` rules; targets pass `OsFs` confinement before opening.
* **Social-engineered `why` prose (`P-02`, `P-03`):** `why` text stays untrusted display data. `Cedar` policies never read `why` to widen permissions or suppress `Tier-3` approvals.
* **Secret leakage in `why` or `show-request` (`K-INV-12`):** `LinearSecretMatcher` scrubs `why`, `detail_redacted`, and `CMD_SESSION_SHOW_REQUEST` payloads before display, storage, or audit hashing.
* **Replay nondeterminism and drift (`P-04`):** `ptc_memo_log` binds every memoized entry to `workspace_head_oid` and `args_blake3`. Head drift triggers `WorktreeDrift` (`TurnCondition`) instead of silently replaying stale outputs.
* **Cross-workspace inspection leakage:** `inspect_agent` requires a `Cedar` allow decision scoped to the caller's workspace and redacts tokens, keys, and raw environment variables.
* **DoS bounds (`P-07`):** Candidate extraction caps at `128` spans per block, grounding stops at `25 ms`, and memo logs cap at `64` calls / `4 MiB` (`OQ-GRD-2`).

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This RFC |
| :--- | :--- | :--- | :--- |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Capability-scoped authority keeps `ToolWhy` prose strictly outside `Cedar` policy decisions. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | Separates untrusted model text (`why`, replies) from trusted control flow and restarts. |
| [`2612.40537v1`](https://arxiv.org/abs/2612.40537v1) | `counterpoint` | [agents](../research/agents.md) | Highlights spec-code drift, motivating live `Bucket D` reply grounding checks. |
| [`2612.26127v1`](https://arxiv.org/abs/2612.26127v1) | `threat` | [agents](../research/agents.md) | Delegation forgery risks require `Cedar`-scoped `inspect_agent` and signed restarts. |
| [`2611.36401v1`](https://arxiv.org/abs/2611.36401v1) | `validate` | [memory](../research/memory.md) | Provenance-gated records guide `ptc_memo_log` digest binding and `Unverified` honesty. |
| [`2612.37651v1`](https://arxiv.org/abs/2612.37651v1) | `adopt` | [agents](../research/agents.md) | Structured security reasoning motivates concise `why` fields on mutating tool calls. |

---

## Detailed Implementation Plan and Verification Gates

### Target Files (All Inside Frozen `44`-Crate Workspace)

1. `crates/srx-proto/src/version.rs` and `crates/srx-proto/src/grounding.rs` (`Modify`/`Create`): Register `EXT_CAP_GROUNDING_V1`, opcodes `0x0384..=0x0389`, and `postcard` DTOs.
2. `crates/srx-store/src/ddl.rs` (`Modify`): Add `KERNEL_V28_DDL` with `STRICT` tables `turn_conditions` and `ptc_memo_log`.
3. `crates/srx-kit/src/grounding.rs` and `crates/srx-kit/src/presentation.rs` (`Create`): Pure `wasm32`-clean candidate extractor, `PresentationSpan` enum, and `AgentInspectorSnapshot` view model.
4. `crates/srx-index/src/grounding.rs` (`Create`): Batched read-only `OsFs`, SCIP, and static flag manifest verifier (`<= 25 ms` budget).
5. `crates/srx-agent/src/types.rs` and `crates/srx-agent/src/loop_exec.rs` (`Modify`): Mandatory `ToolWhy` validation, `TurnCondition` halting, `inspect_agent` tool, and scrubbed wire request capture.
6. `crates/srx-wasm/src/ptc/` (`Modify`): Add `PtcReplayMode::MemoizedReplay` driver alongside `srx-ptc-ckpt-v1`.
7. `crates/srx-policy/` (`Modify`): Add `Cedar` actions for `inspect_agent` and `turn_restart_invoke`; verify zero policy reads of `ToolWhy`.
8. `crates/srxd/`, `crates/srx-ui/`, `crates/srx-tui/`, `crates/srx-web/`, `crates/srx-mobile/`, and `crates/srx/` (`Modify`): Wire RPC handlers, six-surface presenters, `"srx_grounding_v1"` audit records, and CLI verbs (`ground`, `inspect`, `show-request`, `restart`).

### Verification Gates

* **Unit and contract tests:** `cargo test -p srx-proto -p srx-kit -p srx-index -p srx-agent -p srx-store -p srx-wasm -p srx-policy` covering BiDi/ANSI stripping, `K-INV-12` scrubbing, `<= 128` span caps, missing `why` rejection, `PolicyBlocked` non-bypass, and `workspace_head_oid` replay drift rejection.
* **Latency and RSS probe:** Confirm reply grounding finishes in `<= 25 ms` per sealed block without waking `srx-index` above `< 30 MiB` idle RSS.
* **Surface and safety gates:** Verify `INV-SURF-02` (no executable presentation tags), `VER-SURF-27` (`Esc`-blocked `SafetyCapsule` with `why`), `INV-SURF-10` (read-only `--kiosk-tv`), and `0 B` browser storage in `srx-web`.
* **Workspace hygiene:** `cargo xtask docs check`, `cargo xtask research check`, and `cargo xtask validate` pass with zero errors.
