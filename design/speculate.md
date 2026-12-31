# RFC-H1B: Speculative Drafts, Fail-Closed AC Power Gate, and Bounded Dream Worker

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Implemented (`01e444d71`, `65e0899a9`, `0ed44915f`, `3c61bb6ca`, [ADR-0049](../adr/0049-speculate.md))
* **Date:** `2026-12-31`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [HAVO Umbrella](./havo.md) | [RFC-H1 Attention](./attention.md) | [Checkpoint 0C Bootstrap](./bootstrap.md) | [Frontier](./frontier.md) | [Convergence](./convergence.md) | [Edge Ingress](./ingress.md) | [Review Units (RFC-A)](./review.md) | [Storage](./storage.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [ADR-0038: Frontier](../adr/0038-frontier.md) | [ADR-0040: Convergence](../adr/0040-convergence.md) | [ADR-0041: Schema](../adr/0041-schema.md) | [ADR-0045: Attention](../adr/0045-attention.md) | [ADR-0046: Ingress](../adr/0046-ingress.md) | [ADR-0049: Speculate](../adr/0049-speculate.md) | [Core Principles](../principles/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `BackgroundIo` | Lowest broker priority (`ResourcePriority::BackgroundIo = 0`) in [broker.rs](../crates/srx-kernel/src/broker.rs). |
| `Ghost Commit` | Hidden repository commit stored inside `ghost_commits` that does not pollute `git status`. |
| `Head Drift` | Condition where the workspace `HEAD` OID changes after Sharbh starts a speculative draft. |
| `IdleResourceGate` | Resource check struct in [rules.rs](../crates/srx-dream/src/rules.rs) that blocks background work when busy. |
| `PowerSourceProbe` | Thin trait inside [hardware.rs](../crates/srx-sys/src/hardware.rs) that wraps existing OS power probes. |
| `SpeculatePlanItem` | Airgapped Cedar action that allows idle pre-builds without changes to `DispatchPlanTask`. |
| `Speculative Draft` | Opt-in, AC-only, disposable pre-build artifact stored separately from `shadow_outbox`. |

---

## Overview

`RFC-H1B` defines opt-in **Speculative Drafts** for idle, AC-powered hosts inside the frozen `44`-crate Track A workspace. When a developer leaves a laptop idle on mains power, a bounded `srx-dream` worker pre-builds an `OperatorSigned` `plan/` item inside a disposable CoW worktree.

If the developer opens that task later, Sharbh shows the verified draft immediately. If `HEAD` moves, AC power drops, or input arrives, Sharbh aborts or discards the draft cleanly.

All normative extensions land additively atop `KERNEL_V23_DDL` (`96` tables, [ADR-0046](../adr/0046-ingress.md)). This implementation ships `KERNEL_V24_DDL` (`97` tables, [ADR-0049](../adr/0049-speculate.md)), spends `0` primary `CapFlags` bits, reuses the reserved `DREAM` opcode range (`0x0BE0..=0x0BE3`), and keeps `srx-audit.db` frozen at `user_version = 1`.

---

## The Problem

Developers wait minutes when they ask an agent to build and verify a known next task from an approved plan. However, naive background pre-builds cause four real failures:

1. **Trap dilution:** Routing local build drafts through `shadow_outbox` mixes reversible artifacts with trapped non-reversible outbound calls ([ADR-0038](../adr/0038-frontier.md)).
2. **Policy widening:** Running pre-builds via `DispatchPlanTask` forces changes to `inv-3e-plan-dispatch-non-human` and `inv-3e-plan-dispatch-receipt`.
3. **Battery and RAM drain:** Background `rustc` jobs drain laptop batteries, stall keystrokes, and push `16 GiB` machines into swap.
4. **Silent spend:** Unbounded speculative calls incur unexpected cloud token charges before any human asks for the task.

`RFC-H1B` solves all four defects with strict isolation, fail-closed power checks, `BackgroundIo` limits, and a `$0.00` default cloud spend cap.

---

## Goals

* Keep `speculate_opt_in = false` by default and disable all drafts under `srx --safe-mode`.
* Keep `shadow_outbox` and `inv-3e-plan-dispatch-*` unchanged.
* Reuse existing `srx-sys::hardware` probes and `srx-kernel::broker::ResourcePriority::BackgroundIo` with zero duplicate modules.
* Yield to foreground input in `< 50 ms`, cap active compile leases at `2`, and cap aggregate RAM at `12 GiB`.
* Support `< 5 s` zero-restart emergency freeze via `CMD_SPECULATE_FREEZE` on `Lane::Control`.
* Spend `0` primary `CapFlags` bits and add `0` Track A crates (`44` frozen).

## Non-Goals

* Enabling speculation on battery power, `LowPower` mode, or `Unsupported` power probes by default.
* Allowing nonzero cloud spend without an explicit operator override.
* Adding a new `crates/srx-sys/src/power.rs` module or unsafe OS FFI calls (`srx-sys` keeps `#![forbid(unsafe_code)]`).
* Implementing `Lane 1` `.wasm` checker lifecycle, `ReplayTapeV2` unification, or symbol-level OCC (owned by [checkers.md](./checkers.md), `RFC-H1C`).
* Performing external network requests or outbound tool calls during speculative runs (`AirgapLocal` only).

## Open Questions

* **`OQ-H1B-1` (Headless Linux servers):** Should `speculate_allow_headless_mains = true` require a signed local config file or a CLI flag per workspace?
* **`OQ-H1B-2` (Default TTL):** Is a `24 h` TTL on unopened `ghost_commits` drafts sufficient for typical daily plans without disk bloat?
* **`OQ-H1B-3` (Thermal backoff):** Should `RawThermalState::Serious` pause speculation immediately alongside `Battery` power?

---

## Critical User Journeys (CUJs)

### CUJ 1: AC-Powered Idle Pre-Build and Instant Open

* **Given:** Operator sets `speculate_opt_in = true`, laptop reports `(RawPowerState::Ac, RawProbeStatus::Live)`, workspace is idle past `min_idle_secs`, and `plan/` contains an `OperatorSigned` item.
* **When:** `srx-dream --serve` passes `IdleResourceGate` and Cedar `SpeculatePlanItem` checks.
* **Then:** Sharbh builds the item inside a disposable CoW `worktree_leases` slot, saves a `ghost_commits` entry and `speculative_prebuilds` row, leaves `git status` clean, and opens the draft immediately when the developer selects that task.

### CUJ 2: Power Disconnect or Input Yield

* **Given:** A speculative build runs at `ResourcePriority::BackgroundIo (0)`.
* **When:** The developer unplugs AC power or presses a key.
* **Then:** `srx-dream` yields within `< 50 ms`, pauses or aborts the child build, releases its `worktree_leases` slot, and increments `ac_power_skips_total` or `speculative_evictions_total`.

### CUJ 3: Silent Eviction on `HEAD` Drift

* **Given:** A completed draft targets `base_head_oid = A`.
* **When:** Upstream `HEAD` advances to `B` before the developer opens the draft.
* **Then:** `srxd` sets `state = 'Evicted'` with `evicted_reason = 'head_drift'`, reaps the CoW worktree, and shows no stale draft banner.

### CUJ 4: Emergency Freeze at 3 AM

* **Given:** Speculative builds contend with an urgent build or incident investigation.
* **When:** An operator executes `srx speculate freeze` (`CMD_SPECULATE_FREEZE`, `0x0BE3`, `Lane::Control`).
* **Then:** `srxd` flips `org_policy_state` scope `'speculate:drafts'` monotonically, cancels active speculative runs within `< 5 s` with zero daemon restart, and writes `"srx_speculate_v1"` to `srx-audit.db`.

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    subgraph L0["L0 Core (srxd stays under 50 MiB)"]
        HW["srx-sys::hardware (PowerSourceProbe)"]
        POL["srx-policy (SpeculatePlanItem, inv-speculate-1..4)"]
        DB["srx-store (KERNEL_V23_DDL speculative_prebuilds)"]
        BRK["srx-kernel::broker (BackgroundIo = 0)"]
        DMN["srxd (Lane::Control 0x0BE3, Review 0x0BE0, Serial 0x0BE1..0x0BE2)"]
    end
    subgraph L1["L1 VCS and CLI"]
        VCS["srx-vcs (worktree_leases, ghost_commits)"]
        CLI["srx CLI (srx speculate list, open, discard, freeze)"]
    end
    subgraph L2["L2 Lazy Worker"]
        DRM["srx-dream --serve (IdleResourceGate)"]
    end
    subgraph L3["L3 Telemetry and Web"]
        TEL["srx-telemetry (counters, EXT_TAG_TRACE_CTX)"]
        WEB["srx-web (0 B JS badge)"]
    end
    HW --> DRM
    POL --> DMN
    BRK --> DRM
    DMN --> DB
    DMN --> VCS
    DMN --> DRM
    CLI --> DMN
    DRM --> TEL
    DMN --> WEB
```

### 1. Wire Contract (`crates/srx-proto/src/speculate.rs`, `version.rs`)

* **Capability token:** Add `EXT_CAP_SPECULATE_V1 = "speculate_v1"` inside `EXT_TAG_CAP_EXT_V2 = 0x0009`. Spend `0` primary `CapFlags` bits (`52/64` remain used).
* **Opcode allocation inside reserved `DREAM` range (`0x0BE0..=0x0BFF`):**

| Constant | Opcode | `srxd` Lane | Purpose |
| :--- | :--- | :--- | :--- |
| `CMD_SPECULATE_DRAFT_LIST` | `0x0BE0` | `Lane::Review` | Read-only list of active and recent drafts. |
| `CMD_SPECULATE_DRAFT_OPEN` | `0x0BE1` | `Lane::Serial` | Promote an unopened draft into a visible workspace branch. |
| `CMD_SPECULATE_DRAFT_DISCARD` | `0x0BE2` | `Lane::Serial` | Evict a draft and release its CoW lease immediately. |
| `CMD_SPECULATE_FREEZE` | `0x0BE3` | `Lane::Control` | Emergency kill-switch (`4` permits, `< 5 s` enforcement). |

* **Versioned DTOs (`#[serde(deny_unknown_fields)]`):**
  * `SpeculateDraftState`: `Queued | Building | Ready | Opened | Evicted | Failed`.
  * `SpeculateDraftRecordV1`: `draft_id`, `workspace_id`, `plan_item_id`, `plan_digest_blake3`, `base_head_oid`, `state`, `cloud_spend_micro_usd`, `evidence_cas_blake3`, `created_ns`, `expires_ns`, `evicted_reason`.
  * Request/response structs: `SpeculateDraftListRespV1`, `SpeculateDraftOpenReqV1`, `SpeculateDraftDiscardReqV1`, `SpeculateFreezeReqV1`.

### 2. Storage Contract (`KERNEL_V23_DDL`, `96` Tables)

Add one `STRICT` table in `crates/srx-store/src/ddl.rs` (omits `IF NOT EXISTS` so corrupt pre-existing schemas abort and restore `.pre-v23.bak`, with a synced regular-copy fallback on ext4 and Windows).

```sql
CREATE TABLE speculative_prebuilds (
    draft_id              BLOB PRIMARY KEY CHECK (length(draft_id) = 16),
    workspace_id          BLOB NOT NULL CHECK (length(workspace_id) = 16),
    plan_item_id          TEXT NOT NULL,
    plan_digest_blake3    BLOB NOT NULL CHECK (length(plan_digest_blake3) = 32),
    base_head_oid         BLOB NOT NULL CHECK (length(base_head_oid) = 20 OR length(base_head_oid) = 32),
    worktree_lease_id     BLOB NULL CHECK (worktree_lease_id IS NULL OR length(worktree_lease_id) = 16),
    ghost_commit_oid      BLOB NULL CHECK (ghost_commit_oid IS NULL OR length(ghost_commit_oid) IN (20, 32)),
    state                 TEXT NOT NULL CHECK (state IN ('Queued','Building','Ready','Opened','Evicted','Failed')),
    evidence_cas_blake3   BLOB NULL CHECK (evidence_cas_blake3 IS NULL OR length(evidence_cas_blake3) = 32),
    cloud_spend_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (cloud_spend_micro_usd >= 0),
    created_ns            INTEGER NOT NULL,
    expires_ns            INTEGER NOT NULL CHECK (expires_ns > created_ns),
    evicted_reason        TEXT NULL
) STRICT;
```

* **Transactional `cas_pins`:** Whenever `evidence_cas_blake3` is non-null, insert `cas_pins(digest, 'speculate_draft', draft_id)` in the same SQLite transaction.
* **Isolation from `shadow_outbox`:** Do not write speculative rows into `shadow_outbox`. Keep `shadow_outbox` strictly for trapped non-reversible outbound tool calls.
* **Frozen `srx-audit.db` v1 namespace:** Record open, discard, eviction, and freeze events under `"srx_speculate_v1"` (`<= 2048` bytes, `schema_ver: 1`) inside `audit_events.ext_jcs` via `crates/srx-kernel/src/audit.rs`.

### 3. Fail-Closed Power and Idle Gate

* **Reuse `srx-sys::hardware`:** Keep `#![forbid(unsafe_code)]`. Add `pub trait PowerSourceProbe` and `NativePowerSourceProbe` inside `crates/srx-sys/src/hardware.rs` returning `(RawPowerState, RawProbeStatus)`. Do not create a duplicate `power.rs` module or duplicate enums.
* **Fail-closed admission:** Only `(RawPowerState::Ac, RawProbeStatus::Live)` admits speculation by default. `Battery`, `LowPower`, `Unknown`, and `RawProbeStatus::Unsupported` block dispatch and increment `ac_power_skips_total`. Headless Linux mains-only hosts require explicit `speculate_allow_headless_mains = true`.
* **Extend `IdleResourceGate` (`crates/srx-dream/src/rules.rs`):** Add checks for power admission, `active_compile_leases <= 2`, `aggregate_ram_mib <= 12_288`, `ResourcePriority::BackgroundIo` (`0`), and input-event yield within `< 50 ms`.

### 4. Cedar Policy (`inv-speculate-1..4`)

Add four actions to `crates/srx-policy/schema/srx.cedarschema`: `SpeculatePlanItem`, `SpeculateDraftOpen`, `SpeculateDraftDiscard`, and `SpeculateFreeze`. Leave `inv-3e-plan-dispatch-non-human` and `inv-3e-plan-dispatch-receipt` untouched.

* **`inv-speculate-1`:** Forbid `SpeculatePlanItem` unless `optIn == true`, `powerAdmitted == true`, and `scopeFrozen == false` (`org_policy_state` `'speculate:drafts'`).
* **`inv-speculate-2`:** Forbid `SpeculatePlanItem` unless `planDigestSigned == true` (`OperatorSigned`) and `egressTier == "AirgapLocal"`.
* **`inv-speculate-3`:** Forbid `SpeculatePlanItem` when `projectedCloudSpendMicroUsd > capCloudSpendMicroUsd` (default cap is `0`).
* **`inv-speculate-4`:** Forbid `SpeculateDraftOpen`, `SpeculateDraftDiscard`, and `SpeculateFreeze` from `Agent`, `Worker`, `Plugin`, `TvKiosk`, `KioskViewer`, and `Observer` principals.

### 5. Bounded `srx-dream` Worker and Six-Surface Ergonomics

* **Worker mode:** Extend `crates/srx-dream/src/main.rs` with `--serve` IPC mode that runs one bounded tick per lease, spawns builds under `BackgroundIo (0)`, and checks `FREEZE` between phases.
* **Visibility rule:** Unopened drafts stay hidden from `git status` via `ghost_commits`. Show a plain-English `Speculative Draft` badge only when the user opens the matching `Task` across `CLI`, `TUI`, `Desktop`, and `Web 0 B JS`.
* **Safe mode and observability:** `srx --safe-mode` disables speculation. Propagate `EXT_TAG_TRACE_CTX` (`TraceId(16) || SpanId(8)`) across `srxd` and `srx-dream`. Expose `speculative_evictions_total` and `ac_power_skips_total` in `srx diag top`.

---

## Alternatives Considered

### Alternative A: Store Speculative Drafts Inside `shadow_outbox`

* **Pros:** Reuses an existing table with zero DDL migration.
* **Cons:** Mixes reversible build caches with trapped non-reversible outbound tool calls. Floods human approval queues and weakens fail-closed security semantics.
* **Reason for Rejection:** Rejected by author: keep `shadow_outbox` strictly for outbound side-effect traps; add `speculative_prebuilds` in `KERNEL_V23_DDL`.

### Alternative B: Reuse `DispatchPlanTask` and Relax `inv-3e`

* **Pros:** Avoids new Cedar action names.
* **Cons:** Weakens `inv-3e-plan-dispatch-non-human` and widens autonomous task execution beyond airgapped pre-builds.
* **Reason for Rejection:** Rejected by author: introduce dedicated airgapped action `SpeculatePlanItem`.

### Alternative C: Add `crates/srx-sys/src/power.rs` With Unsafe OS FFI

* **Pros:** Direct OS battery API access.
* **Cons:** Duplicates existing `srx-sys::hardware` probes and violates `#![forbid(unsafe_code)]` and `K-INV-15`.
* **Reason for Rejection:** Rejected by author: wrap existing `RawPowerState` and `RawProbeStatus` behind `PowerSourceProbe` inside `hardware.rs`.

### Alternative D: Allow Battery or Cloud Speculation by Default

* **Pros:** Produces more ready drafts.
* **Cons:** Drains laptop batteries and burns paid tokens on speculative work that may drift before review.
* **Reason for Rejection:** Rejected by author: default to AC-only, `$0.00` cloud spend, and opt-in activation.

---

## Strategic Analysis Frameworks

### 1. SWOT Analysis

* **Strengths:** Reuses `srx-sys::hardware`, `ResourcePriority::BackgroundIo`, `ghost_commits`, and `worktree_leases` with zero new crates.
* **Weaknesses:** Zero value on battery-only workflows or fast-moving branches with frequent `HEAD` drift.
* **Opportunities:** Removes wait time on predictable `OperatorSigned` plan steps when spare AC compute sits idle.
* **Threats:** Disk pressure from uncollected CoW leases or silent CPU contention if input yield misses `< 50 ms`.

### 2. STRIDE Threat Model

| Threat | Surface | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Unsigned `plan/` item triggers speculation. | `inv-speculate-2` requires `OperatorSigned` digest. |
| **Tampering** | Agent edits draft state or bypasses freeze. | `inv-speculate-4` blocks non-human mutations; monotonic `org_policy_state`. |
| **Repudiation** | Hidden resource usage or surprise eviction. | `"srx_speculate_v1"` audit entries and `evicted_reason` column. |
| **Disclosure** | Speculative run contacts external network. | `AirgapLocal` enforced by `inv-speculate-2`. |
| **DoS** | Background builds stall keystrokes or drain battery. | `PowerSourceProbe` AC gate, `BackgroundIo`, `<= 2` leases, `< 50 ms` yield. |
| **EoP** | Speculation triggers `DispatchPlanTask`. | Separate `SpeculatePlanItem` action keeps `inv-3e` intact. |

### 3. Competitive Positioning and TCO

* **Differentiation:** Competitors run cloud background agents continuously at metered cost. Sharbh offers opt-in local `$0.00` AC-only drafts with fail-closed isolation.
* **TCO impact:** Default `$0.00` cloud spend prevents wasted speculative token bills.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **Solo developer on AC dock:** Wants next planned task ready when switching focus, with zero clutter in `git status`.
* **Security engineer:** Needs guaranteed `AirgapLocal` containment and `< 5 s` freeze on shared build hosts.
* **Switching costs:** Pure Git `ghost_commits` and opt-in defaults keep exit friction zero.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Mitigation |
| :--- | :--- | :--- |
| High discard rate (`> 60%`) on drifting `HEAD` | Medium | Stop-loss rule disables speculation automatically ([havo.md](./havo.md)). |
| Stale CoW lease leak after crash | High | `worktree_leases` PID reaper cleans orphans on daemon restart. |
| Power probe returns `Unsupported` | Low | Fail closed (skip speculation) and increment `ac_power_skips_total`. |

### 6. Go-to-Market (GTM) Strategy

* Ship opt-in behind `EXT_CAP_SPECULATE_V1` in `v0.2.0`/`v0.3.0` after `RFC-H1` soak metrics validate zero-gradient savings. Promote to default only if discard rate stays below `60%` and idle CPU overhead stays below `15%`.

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This RFC |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Micro-kernel isolation keeps `srx-dream` outside `L0` `srxd` RSS bounds. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policies enforce `SpeculatePlanItem` and `inv-speculate-1..4`. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` separates `OperatorSigned` plan digests from untrusted workspace inputs. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` supports lightweight background rule extraction under strict idle gates. |

---

## Detailed Implementation Plan

### Target Files to Create or Modify

1. `crates/srx-proto/src/speculate.rs` (`Create`) and `version.rs`, `lib.rs` (`Modify`): `L0` DTOs, `EXT_CAP_SPECULATE_V1`, and `0x0BE0..=0x0BE3` opcodes.
2. `crates/srx-sys/src/hardware.rs` (`Modify`): Thin `PowerSourceProbe` trait and `NativePowerSourceProbe` wrapping existing `RawPowerState` and `RawProbeStatus`.
3. `crates/srx-policy/schema/srx.cedarschema`, `policies/baseline.cedar`, `tests/speculate_policy.rs` (`Modify`/`Create`): `SpeculatePlanItem`, `SpeculateDraftOpen`, `SpeculateDraftDiscard`, `SpeculateFreeze`, and `inv-speculate-1..4`.
4. `crates/srx-store/src/ddl.rs` and `speculate.rs` (`Modify`/`Create`): `KERNEL_V23_DDL` (`96` tables), `speculative_prebuilds`, backup/rollback drill, transactional `cas_pins`.
5. `crates/srx-kernel/src/audit.rs` (`Modify`): `"srx_speculate_v1"` `ext_jcs` namespace (`<= 2048` bytes).
6. `crates/srx-dream/src/rules.rs` and `main.rs` (`Modify`): Extended `IdleResourceGate` and `--serve` bounded worker loop using `ResourcePriority::BackgroundIo`.
7. `crates/srxd/src/rpc_lanes.rs` and `speculate.rs` (`Modify`/`Create`): Route `0x0BE0` (`Review`), `0x0BE1..=0x0BE2` (`Serial`), and `0x0BE3` (`Control`), enforce `HEAD`-drift eviction and `FREEZE`.
8. `crates/srx/src/main.rs`, `crates/srx-telemetry/src/`, `crates/srx-web/src/` (`Modify`): `srx speculate` CLI, `srx --safe-mode` override, `srx diag top` counters, and `Web 0 B JS` draft badge.

### Verification Plan

* Run `cargo test -p srx-policy --test speculate_policy`, `cargo test -p srx-sys hardware`, `cargo test -p srx-store`, and `cargo test -p srx-dream`.
* Add unit tests confirming `Battery`, `LowPower`, `Unknown`, and `Unsupported` fail closed.
* Add backup/rollback migration test from `KERNEL_V22_DDL` (`95` tables) to `KERNEL_V23_DDL` (`96` tables).
* Verify `CMD_SPECULATE_FREEZE` halts an active speculative run in `< 5 s` while `Lane::Review` is saturated.
* Verify `srx-xtask arch check --strict` and `srx-xtask docs check` pass with `44` crates unchanged.
