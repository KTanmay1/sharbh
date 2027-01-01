# RFC-H1C: Lane 1 Wasm Checker Lifecycle, Canonical ReplayTapeV2, and Contention-Gated OCC

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Implemented
* **Date:** `2026-12-31`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [HAVO Umbrella](./havo.md) | [RFC-H1 Attention](./attention.md) | [RFC-H1B Speculate](./speculate.md) | [RFC-H2 Envelopes](./envelopes.md) | [Convergence](./convergence.md) | [Frontier](./frontier.md) | [Review Units (RFC-A)](./review.md) | [Reproducers (RFC-C1)](./repro.md) | [Checkpoint 0C Bootstrap](./bootstrap.md) | [ADR-0007: Sandbox](../adr/0007-sandbox.md) | [ADR-0009: Shulni](../adr/0009-shulini.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [ADR-0038: Frontier](../adr/0038-frontier.md) | [ADR-0040: Convergence](../adr/0040-convergence.md) | [ADR-0041: Schema](../adr/0041-schema.md) | [ADR-0045: Attention](../adr/0045-attention.md) | [ADR-0049: Speculate](../adr/0049-speculate.md) | [Core Principles](../principles/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `Canonical ReplayTapeV2` | Single unified replay tape format in [replay_tape.rs](../crates/srx-verify/src/replay_tape.rs) carrying `shadow_outbox` digests and trust metadata. |
| `GraphCompleteness` | Index precision enum mapped by `srx_index::scip::map_index_completeness_to_proto`. |
| `Lane 0` | Fast (`< 200 ms`) pure-Rust deterministic AST and `srx-lint` check path with zero WebAssembly execution. |
| `Lane 1` | Lazy `L4` `srx-wasm` linear-memory `srx_eval_v1` check path activated by symbol cone. |
| `Quarantine Tombstone` | Immutable `srx-audit.db` record written when Sharbh quarantines a noisy checker without deletion. |
| `srx_eval_v1` | Frozen linear-memory MVP `.wasm` ABI in [eval_v1.rs](../crates/srx-wasm/src/eval_v1.rs) with zero host or WASI imports. |
| `Symbol Cone` | Set of functions and modules directly reachable from changed symbols (`O(changed_symbols)`). |
| `Symbol Edit Lease` | Short-lived optimistic concurrency lease on leaf symbols inside an `Exact` SCIP module. |
| `TwoHalvesLivenessReceipt` | Proof record in [local_rules.rs](../crates/srx-policy/src/local_rules.rs) requiring one clean pass and one planted defect catch. |

---

## Overview

`RFC-H1C` finishes three Track A capabilities deferred from `RFC-H1` ([attention.md](./attention.md)):

1. **`Lane 1` `.wasm` checker lifecycle:** Promote, meter, quarantine, restore, and retire linear-memory `srx_eval_v1` checkers via lazy `L4` `srx-wasm`.
2. **Canonical `ReplayTapeV2` unification:** Merge the parallel `ReplayTapeV2` definitions in `crates/srx-verify/src/replay.rs` and `crates/srx-verify/src/replay_tape.rs`.
3. **Contention-gated symbol-level OCC:** Broker `symbol_edit_leases` through `L0` `srxd` only when `tier01_leaf_conflicts_total()` crosses threshold and `GraphCompleteness == Exact`.

All work stays inside the frozen `44` Track A crates, respects `L0`–`L4` Cargo walls, spends `0` primary `CapFlags` bits, targets `KERNEL_V25_DDL` (`99` tables, additive after `RFC-H1B` `KERNEL_V24_DDL` = `97` tables), and keeps `srx-audit.db` frozen at `user_version = 1`.

---

## The Problem

Three structural gaps block Sharbh from moving past `RFC-H1` into higher-trust learning (`RFC-H3`):

1. **No lifecycle guard for `.wasm` checkers:** Without `checker_library_stats`, noisy checkers either stall merges or tempt silent auto-deletion that lets faulty runs evict security rules.
2. **Split replay formats:** Both `replay.rs` and `replay_tape.rs` export distinct `ReplayTapeV2` structs, which splits offline `/branch` and `RFC-C1` reproducers across incompatible envelopes.
3. **Coarse conflict handling under contention:** Without measured OCC fallback, parallel leaf edits serialize unnecessarily, yet naive always-on OCC violates `L1 -> L2` bans and burns retry tokens on macros and `Partial` graphs.

`RFC-H1C` closes all three gaps with strict layer isolation and fail-closed defaults.

---

## Goals

* Keep `Lane 0` (`< 200 ms`) strictly pure Rust with zero WebAssembly startup cost.
* Run `Lane 1` checkers inside lazy `L4` `srx-wasm` (`srx_eval_v1`, zero host or WASI imports) using symbol-cone activation.
* Prevent silent checker deletion: quarantine noisy checkers with an `srx-audit.db` tombstone and require human `ApprovalReceipt` for retirement.
* Unify all `ReplayTapeV2` consumers onto `replay_tape.rs` with `TrustRank`, `env_canon_sha256`, `parent_turn_id`, and crypto-shredding key metadata.
* Gate `symbol_edit_leases` strictly behind live `tier01_leaf_conflicts_total()` contention and `GraphCompleteness == Exact`, with a hard cap of `2` retries.
* Spend `0` primary `CapFlags` bits and use earmarked `0x0DF6..=0x0DF7` plus `0x0DF8`.

## Non-Goals

* Adopting `WASI 0.3` Component Model inside Track A before `Shulni` passes `G10` ([ADR-0007](../adr/0007-sandbox.md), [ADR-0009](../adr/0009-shulini.md)).
* Letting `L1` `srx-vcs` import `L2` `srx-index` or letting `L0` `srxd` link `wasmtime`.
* Enabling OCC on proc-macros, blanket traits, `Cargo.toml`, `Cargo.lock`, unsupported languages, or `Partial`/`Truncated` index graphs.
* Deleting checkers automatically without a human `ApprovalReceipt`.
* Training LoRA adapters or value rankers (owned by `RFC-H3`).

## Open Questions

* **`OQ-H1C-1` (Noise threshold, resolved):** Auto-quarantine uses integer math: `(runs_total >= 20 && false_positives_total >= 3)` OR `(runs_total >= 40 && false_positives_total * 20 >= runs_total)`.
* **`OQ-H1C-2` (Legacy shim removal, resolved):** Keep deprecated `replay.rs` `ReplayTapeV2` shims through `v0.2.0` and remove them in `v0.3.0`.
* **`OQ-H1C-3` (Contention window, resolved):** Evaluate `leaf_conflicts >= 3` per rolling `100`-merge window (`MIN_OCC_LEAF_CONFLICTS = 3`, `OCC_MERGE_WINDOW = 100`).

---

## Critical User Journeys (CUJs)

### CUJ 1: Promote and Run a `Lane 1` `srx_eval_v1` Checker

* **Given:** A developer supplies a `.wasm` checker that satisfies `srx_eval_v1` (zero host imports) and passes `TwoHalvesLivenessReceipt`.
* **When:** The developer promotes the checker via `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`).
* **Then:** `srxd` pins `wasm_blake3` and `liveness_receipt_blake3` in `cas_pins`, marks the checker `Active`, and invokes lazy `L4` `srx-wasm` only on edits intersecting its symbol cone.

### CUJ 2: Quarantine-First Anti-Eviction

* **Given:** An `Active` checker produces repeated flakes or false positives.
* **When:** Its recorded failure rate crosses threshold.
* **Then:** Sharbh sets `state = 'Quarantined'`, writes an `"srx_checker_lib_v1"` tombstone in `srx-audit.db`, raises `WalkthroughRequired`, and blocks silent deletion until an operator restores it or submits a signed `ApprovalReceipt` to retire it.

### CUJ 3: Unified Canonical `ReplayTapeV2`

* **Given:** Offline `/branch` replay and `RFC-C1` incident reproducers record session turns.
* **When:** Both call `srx_verify::replay_tape::record_replay_tape_v2`.
* **Then:** Both emit one `srx.verify.replay/v2\0` CAS blob containing `shadow_outbox` digests, `TrustRank`, `WorkspaceTrustDecision`, `env_canon_sha256`, `parent_turn_id`, and `crypto_shred_key_id`.

### CUJ 4: Contention-Gated OCC and `Partial` Index Fallback

* **Given:** Parallel agents collide on leaf functions inside an `Exact` SCIP module after `tier01_leaf_conflicts_total()` reaches `>= 3` conflicts per `100` merges.
* **When:** Two edits target distinct leaf symbols in the same file.
* **Then:** `srxd` brokers `symbol_edit_leases` over IPC with at most `2` retries. If an edit touches a macro, trait impl, `Cargo.toml`, or `Partial` graph, Sharbh displays `Partial code index` and serializes straight to `Tier 2` `LocalRefineryQueue`.

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    subgraph L0["L0 Core Broker"]
        DMN["srxd (0x0DF6..0x0DF8, IPC Broker)"]
        POL["srx-policy (TwoHalvesLivenessReceipt, inv-checker-1..3)"]
        DB["srx-store (KERNEL_V25_DDL, 99 Tables)"]
    end
    subgraph L1["L1 VCS and Verify"]
        VCS["srx-vcs (tier01_leaf_conflicts_total, Refinery)"]
        VER["srx-verify (Canonical replay_tape.rs)"]
    end
    subgraph L2["L2 Index"]
        IDX["srx-index (SCIP, GraphCompleteness)"]
    end
    subgraph L4["L4 Lazy Worker"]
        WSM["srx-wasm (srx_eval_v1 MVP, zero host imports)"]
    end
    DMN --> DB
    DMN --> POL
    DMN --> VCS
    DMN --> VER
    DMN --> IDX
    DMN --> WSM
```

*Layer rule:* `srx-vcs` (`L1`) never imports `srx-index` (`L2`), and `srxd` (`L0`) never links `wasmtime`. `srxd` brokers all cross-layer calls over IPC.

### 1. Wire Contract (`crates/srx-proto/src/checkers.rs`, `version.rs`)

* **Capability token:** Add `EXT_CAP_CHECKER_LIB_V1 = "checker_lib_v1"` in `EXT_TAG_CAP_EXT_V2 = 0x0009`. Spend `0` primary `CapFlags` bits.
* **Opcode allocation inside `HAVO` tail (`0x0DF6..=0x0DFF`, leaves `0x0DF9..=0x0DFF` free):**

| Constant | Opcode | `srxd` Lane | Purpose |
| :--- | :--- | :--- | :--- |
| `CMD_CHECKER_LIB_LIST` | `0x0DF6` | `Lane::Review` | List checker metrics, states, and quarantine tombstones. |
| `CMD_CHECKER_LIB_MUTATE` | `0x0DF7` | `Lane::Serial` | Human-only promote, restore, or retire (with `ApprovalReceipt`). |
| `CMD_SYMBOL_LEASE_STATUS` | `0x0DF8` | `Lane::Review` | Read-only view of active `symbol_edit_leases` and fallback counts. |

* **Versioned DTOs (`#[serde(deny_unknown_fields)]`):** `CheckerLifecycleState` (`Draft | Active | Quarantined | Retired`), `CheckerLibraryStatV1`, `CheckerMutateReqV1`, `SymbolEditLeaseV1`.

### 2. Storage Contract (`KERNEL_V25_DDL`, `99` Tables)

Add two `STRICT` tables in `crates/srx-store/src/ddl.rs` after `KERNEL_V24_DDL` (omits `IF NOT EXISTS`; CoW `.pre-v25.bak` backup with synced regular-copy fallback on ext4 and Windows).

```sql
CREATE TABLE checker_library_stats (
    checker_id              TEXT PRIMARY KEY,
    wasm_blake3             BLOB NOT NULL CHECK (length(wasm_blake3) = 32),
    liveness_receipt_blake3 BLOB NOT NULL CHECK (length(liveness_receipt_blake3) = 32),
    retired_approval_blake3 BLOB NULL CHECK (retired_approval_blake3 IS NULL OR length(retired_approval_blake3) = 32),
    state                   TEXT NOT NULL CHECK (state IN ('Draft','Active','Quarantined','Retired')),
    runs_total              INTEGER NOT NULL DEFAULT 0 CHECK (runs_total >= 0),
    catches_total           INTEGER NOT NULL DEFAULT 0 CHECK (catches_total >= 0),
    false_positives_total   INTEGER NOT NULL DEFAULT 0 CHECK (false_positives_total >= 0),
    p95_ms                  INTEGER NOT NULL DEFAULT 0 CHECK (p95_ms >= 0),
    updated_ns              INTEGER NOT NULL
) STRICT;

CREATE TABLE symbol_edit_leases (
    lease_id           BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    workspace_id       BLOB NOT NULL CHECK (length(workspace_id) = 16),
    symbol_id          TEXT NOT NULL,
    file_path          TEXT NOT NULL,
    owner_session_id   BLOB NOT NULL CHECK (length(owner_session_id) = 16),
    graph_completeness TEXT NOT NULL CHECK (graph_completeness = 'Exact'),
    retry_count        INTEGER NOT NULL DEFAULT 0 CHECK (retry_count BETWEEN 0 AND 2),
    expires_ns         INTEGER NOT NULL
) STRICT;
```

* **Transactional `cas_pins`:** Pin `wasm_blake3`, `liveness_receipt_blake3`, and non-null `retired_approval_blake3` inside the same SQLite transaction.
* **Frozen `srx-audit.db` v1 namespace:** Record promote, quarantine tombstone, restore, and retire actions under `"srx_checker_lib_v1"` (`<= 2048` bytes, `schema_ver: 1`) in `audit_events.ext_jcs`.

### 3. `Lane 1` `.wasm` Checker Lifecycle

* **ABI wall:** Every `Lane 1` checker must pass `srx-wasm::eval_v1` validation (zero host/WASI imports, exports `"memory"`, `cabi_realloc`, and `eval_check`).
* **Symbol-cone activation:** `srxd` queries `srx-index` for changed symbols and dispatches only matching `Active` checkers to lazy `L4` `srx-wasm`.
* **Promotion and anti-eviction:** Promotion requires a verified `TwoHalvesLivenessReceipt`. Noisy checkers transition strictly to `Quarantined` with a tombstone and `WalkthroughRequired` alert. Only a human `ApprovalReceipt` transitions a checker to `Retired`.

### 4. Canonical `ReplayTapeV2` Unification

* **Single canonical writer:** Promote `crates/srx-verify/src/replay_tape.rs` (`REPLAY_TAPE_V2_MAGIC = b"srx.verify.replay/v2\0"`) as the sole `ReplayTapeV2` implementation.
* **Fold legacy v2 fields:** Move `shadow_outbox` digest binding (`MAX_SHADOW_OUTBOX_ENTRIES = 512`) and `verify_replay_tape_v2` from `crates/srx-verify/src/replay.rs` into `replay_tape.rs`.
* **Day-1 trajectory metadata:** Require `TrustRank`, `WorkspaceTrustDecision`, `env_canon_sha256`, `parent_turn_id`, pre-injection `LinearSecretMatcher` scrub, and `crypto_shred_key_id`.
* **Migration shim:** Keep `replay.rs` strictly for legacy v1 `ReplayTape` plus temporary deprecated re-exports. Update `crates/srx-verify/tests/replay_v2.rs` to test the unified module.

### 5. Contention-Gated Symbol-Level OCC

* **Activation gate:** Activate `symbol_edit_leases` only when `srx_vcs::refinery::tier01_leaf_conflicts_total()` reports `>= 3` leaf conflicts per `100` merges AND `srx_index::scip::map_index_completeness_to_proto(...) == srx_proto::GraphCompleteness::Exact`.
* **Immediate `Tier 2` serialization:** Serialize proc-macros, blanket traits, `Cargo.toml`, `Cargo.lock`, unsupported languages, and `Partial`/`Truncated` graphs through `LocalRefineryQueue`. Display `Partial code index` when downgraded.
* **Retry cap:** Enforce `retry_count <= 2` (`CHECK (retry_count BETWEEN 0 AND 2)`), strictly below `P-09` `AttemptCap = 3`.

### 6. Cedar Policy (`inv-checker-1..3`)

* **`inv-checker-1`:** Forbid `CheckerMutate` from `Agent`, `Worker`, `Plugin`, `TvKiosk`, `KioskViewer`, and `Observer`.
* **`inv-checker-2`:** Forbid `CheckerMutate` with `op == "Retire"` unless `hasApprovalReceipt == true`.
* **`inv-checker-3`:** Forbid `CheckerMutate` with `op == "Promote"` when `sessionTainted == true` or `sourceTrustRank < 3`.

---

## Alternatives Considered

### Alternative A: Run `.wasm` Checkers Inside `Lane 0`

* **Pros:** One check lane to manage.
* **Cons:** Breaks the `< 200 ms` `Lane 0` latency budget and pulls `wasmtime` work into hot interactive checks.
* **Reason for Rejection:** Rejected by author: keep `Lane 0` pure Rust and run `srx_eval_v1` in lazy `L4` `Lane 1`.

### Alternative B: Auto-Delete High-Flake Checkers

* **Pros:** Zero alert fatigue from noisy checks.
* **Cons:** Lets faulty or adversarial runs induce flakes and silently remove security gates.
* **Reason for Rejection:** Rejected by author: quarantine with `srx-audit.db` tombstone and require human `ApprovalReceipt` to retire.

### Alternative C: Keep Both `ReplayTapeV2` Modules in `srx-verify`

* **Pros:** Zero refactor risk today.
* **Cons:** Splits `/branch` and `RFC-C1` onto incompatible tape schemas before `RFC-H3` trajectory capture.
* **Reason for Rejection:** Rejected by author: unify onto `replay_tape.rs` with temporary deprecated re-exports.

### Alternative D: Import `srx-index` From `srx-vcs` or Run Always-On OCC

* **Pros:** Direct function calls without IPC.
* **Cons:** Violates the `L1 -> L2` wall (`ADR-0034`), breaks on `Partial` macro graphs, and burns retry tokens.
* **Reason for Rejection:** Rejected by author: broker leaf-only `Exact` OCC via `srxd` IPC behind live contention metrics.

### Alternative E: Adopt `WASI 0.3` Component Model Now

* **Pros:** Richer WIT capability descriptors.
* **Cons:** Violates accepted `ADR-0007`, `ADR-0009`, and `ADR-0040`.
* **Reason for Rejection:** Rejected by author: keep `srx_eval_v1` linear-memory MVP until `Shulni` passes `G10`.

---

## Strategic Analysis Frameworks

### 1. SWOT Analysis

* **Strengths:** Reuses `srx_eval_v1`, `TwoHalvesLivenessReceipt`, `tier01_leaf_conflicts_total()`, and `srx-index::scip` inside `44` crates.
* **Weaknesses:** Line-based SCIP scanner downgrades complex Rust macros to `Partial`, forcing `Tier 2` fallback.
* **Opportunities:** Reusable verified checkers compound into an organizational asset across every task.
* **Threats:** Flake-induced check fatigue or `replay.rs` shim drift delaying `RFC-H3`.

### 2. STRIDE Threat Model

| Threat | Surface | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Malicious `.wasm` checker impersonates trusted rule. | `wasm_blake3` pin plus `inv-checker-3` taint block. |
| **Tampering** | Agent retires active checker or edits replay tape. | `inv-checker-1..2` and `srx.verify.replay/v2\0` hash chain. |
| **Repudiation** | Checker disappears without trace. | `"srx_checker_lib_v1"` quarantine tombstone in `srx-audit.db`. |
| **Disclosure** | `.wasm` checker leaks repo data over network. | `srx_eval_v1` forbids all host and WASI imports. |
| **DoS** | Slow checker or OCC retry loop stalls merges. | Symbol-cone activation, `Lane 1` isolation, `retry_count <= 2`. |
| **EoP** | Untrusted session promotes tainted checker. | `sourceTrustRank >= 3` and `TwoHalvesLivenessReceipt`. |

### 3. Competitive Positioning and TCO

* **Differentiation:** Competitors run probabilistic LLM critics repeatedly on every PR. Sharbh turns repeated findings into deterministic `srx_eval_v1` checkers with zero token cost per run.
* **TCO impact:** Symbol-cone activation runs checks in `O(changed_symbols)` rather than full-repo sweeps.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **Staff engineer:** Needs one place to inspect checker catches, false positives, and restore quarantined checks.
* **Parallel agent operator:** Needs automatic conflict recovery on leaf functions without losing deterministic build safety.
* **Switching costs:** Standard MVP `.wasm` binaries and canonical JSON/CAS replay tapes stay portable.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Mitigation |
| :--- | :--- | :--- |
| First-call `Lane 1` Wasm spawn adds `10–50 ms` | Low | Keep `Lane 0` pure Rust; run `Lane 1` off the hot path. |
| `Partial` macro graph triggers bad OCC commit | Critical | SQLite `CHECK (graph_completeness = 'Exact')` plus `Tier 2` fallback. |
| Replay blob evicted by `24 h` orphan GC | High | Transactional `cas_pins` insert on every tape and checker digest. |

### 6. Go-to-Market (GTM) Strategy

* Land canonical `ReplayTapeV2` unification first to unlock clean `H1 -> H2` trajectories. Ship `checker_library_stats` once real `srx_eval_v1` suites run, and unlock OCC strictly after measured contention justifies it.

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This RFC |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` enforces `inv-checker-1..3` for promote, quarantine, and retire. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` enforces `TrustRank` separation in `ReplayTapeV2` and checker promotion. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks justify quarantine-first defense against check eviction. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` informs graduation from repeated review catches to reusable checkers. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `adopt` | [verification](../research/verification.md) | Hardened checker testing grounds `TwoHalvesLivenessReceipt` validation. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Property-based testing guides `proptest` fuzzing of unified `ReplayTapeV2` codecs. |

---

## Detailed Implementation Plan

### Target Files to Create or Modify

1. `crates/srx-proto/src/checkers.rs` (`Create`), `version.rs` (`Modify`), `lib.rs` (`Modify`): `EXT_CAP_CHECKER_LIB_V1`, `0x0DF6..=0x0DF8`, and versioned DTOs.
2. `crates/srx-policy/schema/srx.cedarschema`, `policies/baseline.cedar`, `tests/checker_policy.rs` (`Modify`/`Create`): `CheckerMutate` action and `inv-checker-1..3`.
3. `crates/srx-store/src/ddl.rs` and `checkers.rs` (`Modify`/`Create`): `KERNEL_V25_DDL` (`99` tables), `checker_library_stats`, `symbol_edit_leases`, transactional `cas_pins`.
4. `crates/srx-kernel/src/audit.rs` (`Modify`): `"srx_checker_lib_v1"` `ext_jcs` namespace (`<= 2048` bytes).
5. `crates/srx-verify/src/replay_tape.rs`, `replay.rs`, `tests/replay_v2.rs`, `tests/replay_tape_v2.rs` (`Modify`): Canonical `ReplayTapeV2` merge with `shadow_outbox` digests, `TrustRank`, and crypto-shredding key ID.
6. `crates/srxd/src/rpc_lanes.rs` and `checkers.rs` (`Modify`/`Create`): Route `0x0DF6` (`Review`), `0x0DF7` (`Serial`), `0x0DF8` (`Review`), broker `srx-index` symbol cone, lazy `L4` `srx-wasm`, and contention-gated OCC.
7. `crates/srx/src/main.rs`, `crates/srx-telemetry/src/`, `crates/srx-web/src/` (`Modify`): `srx checker list|promote|restore|retire`, `checker_pruned_total` counter, and `Partial code index` badge.

### Verification Plan

* Run `cargo test -p srx-verify --test replay_v2 --test replay_tape_v2` and `proptest` round-trip checks on unified `ReplayTapeV2`.
* Run `cargo test -p srx-policy --test checker_policy` verifying `inv-checker-1..3` deny agents, tainted promotes, and unapproved retires.
* Run `cargo test -p srx-wasm --test eval_mvp` confirming zero host/WASI imports.
* Add migration test `KERNEL_V24_DDL -> KERNEL_V25_DDL` verifying `CHECK (graph_completeness = 'Exact')` and `CHECK (retry_count BETWEEN 0 AND 2)`.
* Confirm `srx-xtask arch check --strict` passes with zero `srx-vcs -> srx-index` or `srxd -> wasmtime` edges.

### Delivery Status

All three implementation commits landed on `main` inside the frozen `44`-crate Track A workspace ([ADR-0050](../adr/0050-checkers.md)):

* **Contracts, policy, audit, and storage (`712173278`):** Added `EXT_CAP_CHECKER_LIB_V1`, `0x0DF6..=0x0DF8`, `inv-checker-1..3`, `"srx_checker_lib_v1"`, and `KERNEL_V25_DDL` (`99` tables, `checker_library_stats`, `symbol_edit_leases`).
* **Canonical `ReplayTapeV2` (`e004b63b6`):** Unified `replay_tape.rs` with `shadow_outbox`, `TrustRank`, `WorkspaceTrustDecision`, `parent_turn_id`, `crypto_shred_key_id`, and `proptest` fuzzing.
* **Daemon, telemetry, CLI, and web (`a95ac5a4b`):** Added `srx-telemetry` counters, `srxd` RPC handlers (`0x0DF6..=0x0DF8`), `srx checker` CLI, `srx diag top` counters, and `0 B JS` `GET /checkers`.
