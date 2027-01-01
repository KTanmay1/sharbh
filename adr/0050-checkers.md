# ADR-0050: Lane 1 Wasm Checker Lifecycle, Canonical ReplayTapeV2, and Contention-Gated OCC (`RFC-H1C`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2027-01-01`
* **Scope:** `EXT_CAP_CHECKER_LIB_V1`, `HAVO` tail `0x0DF6..=0x0DF8`, `KERNEL_V25_DDL` (`99` tables), `inv-checker-1..3`, `"srx_checker_lib_v1"` audit `ext_jcs`, canonical `ReplayTapeV2` unification, `srx-telemetry` counters, `srxd` broker helpers, `srx checker` CLI, and `0 B JS` `srx-web` `/checkers` UI (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-verify`, `srx-telemetry`, `srxd`, `srx`, `srx-web`).

## Context

[design/checkers.md](../design/checkers.md) (`RFC-H1C`) completes three Track A capabilities deferred from `RFC-H1` inside the frozen `44`-crate workspace:

1. Noisy `.wasm` checkers lacked lifecycle stats and quarantine-first anti-eviction controls.
2. Parallel `ReplayTapeV2` structs in `crates/srx-verify/src/replay.rs` and `crates/srx-verify/src/replay_tape.rs` split offline replay and incident reproducers across incompatible envelopes.
3. Parallel leaf edits lacked contention-gated optimistic concurrency control without breaking the `L1 -> L2` import wall or enabling OCC on `Partial` macro graphs.

Because `ADR-0049` already advanced `srx-kernel.db` to `KERNEL_V24_USER_VERSION = 24` (`97` tables), `RFC-H1C` lands additively as `KERNEL_V25_DDL` (`99` tables).

## Decision

1. **Disjoint wire contract (`0x0DF6..=0x0DF8`, `EXT_CAP_CHECKER_LIB_V1`):** Negotiate `EXT_CAP_CHECKER_LIB_V1 = "checker_lib_v1"` inside `EXT_TAG_CAP_EXT_V2` (`0x0009`), spending `0` primary `CapFlags` bits. Allocate `CMD_CHECKER_LIB_LIST` (`0x0DF6`), `CMD_CHECKER_LIB_MUTATE` (`0x0DF7`), and `CMD_SYMBOL_LEASE_STATUS` (`0x0DF8`) in the `HAVO` tail (`0x0DF6..=0x0DFF`).
2. **Additive `KERNEL_V25_DDL` (`99` tables):** Add `STRICT` tables `checker_library_stats` (`NonRewindable`) and `symbol_edit_leases` (`Rewindable`, SQL `CHECK (graph_completeness = 'Exact')`, `CHECK (retry_count BETWEEN 0 AND 2)`) without `IF NOT EXISTS`. Pin `wasm_blake3`, `liveness_receipt_blake3`, and non-null `retired_approval_blake3` transactionally in `cas_pins` under `owner_kind = "checker_lib"` using a deterministic 16-byte SHA-256 owner ID.
3. **Quarantine-first anti-eviction and `OQ-H1C-1` thresholds:** Auto-quarantine `Active` checkers with integer math when `(runs_total >= 20 && false_positives_total >= 3)` OR `(runs_total >= 40 && false_positives_total * 20 >= runs_total)`. Never delete rows automatically. Record lifecycle events under `"srx_checker_lib_v1"` (`<= 2048` bytes) in frozen `srx-audit.db` `v1`.
4. **Cedar deny-wins invariants (`inv-checker-1..3`):** Add `CheckerPolicyContext` and `CheckerMutate`. Restrict mutations to human operators (`inv-checker-1`), require `ApprovalReceipt` on `Retire` (`inv-checker-2`), and require untainted `sourceTrustRank >= 3` plus `TwoHalvesLivenessReceipt` on `Promote` (`inv-checker-3`).
5. **Canonical `ReplayTapeV2` unification (`OQ-H1C-2`):** Promote `crates/srx-verify/src/replay_tape.rs` as the single canonical writer/verifier binding `shadow_outbox`, `TrustRank`, `WorkspaceTrustDecision`, `parent_turn_id`, and `crypto_shred_key_id`. Keep deprecated shims in `replay.rs` through `v0.2.0` (targeted for `v0.3.0` removal).
6. **Contention-gated `Exact`-only OCC (`OQ-H1C-3`):** Broker `symbol_edit_leases` inside `L0` `srxd` (zero `srx-vcs -> srx-index` or `srxd -> wasmtime` links) only when `leaf_conflicts >= 3` per rolling `100`-merge window and `GraphCompleteness == Exact`. Disqualify `Cargo.toml`, `Cargo.lock`, macros, and blanket impls straight to `Tier 2`.
7. **Telemetry, CLI, and `0 B JS` Web surfaces:** Add lock-free atomic counters in `srx-telemetry`, `srx checker <list|promote|restore|retire|leases>`, `srx diag top` checker counters, and `0 B JS` `srx-web` `GET /checkers` with CSRF-protected `POST /checkers/<id>/restore` and `POST /checkers/<id>/retire`.

## Consequences

* **Positive:** Adds `Lane 1` checker lifecycle guards, unifies `ReplayTapeV2`, and adds contention-gated OCC inside `44` Track A crates with `0` new external Cargo dependencies, `0` upward `L0`–`L4` edges, `0` primary `CapFlags` bits spent, and `srx-audit.db` frozen at `user_version = 1`.
* **Trade-off:** Deprecated `replay.rs` shims remain until `v0.3.0` to avoid breaking existing callers; `Partial` macro graphs serialize to `Tier 2` with a `Partial code index` badge.

## Verification

* Commit `712173278`: `srx-proto` `checkers_wire` (3/3), `srx-policy` `checker_policy` (3/3) & `policy` (13/13), `srx-kernel` `audit` (13/13), `srx-store` (22/22 lib + all integration suites incl. `kernel_v25`), `clippy -D warnings`.
* Commit `e004b63b6`: `srx-verify` `replay_tape_v2` (6/6 incl. `proptest`), `replay_v2` (3/3), lib `replay` (2/2), `srx` `convergence_cli` (5/5), `srx-wasm` `eval_mvp`, `srx-xtask arch check --strict`.
* Commit `a95ac5a4b`: `srx-telemetry` `checkers` (1/1), `srxd` `rpc_lanes` (8/8) & `checkers_rpc_e2e` (2/2), `srx` `checkers` (1/1), `srx-web` `checkers_web_e2e` (1/1), `clippy -D warnings`, `srx-xtask arch check --strict`, `srxd` cargo tree clean.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` enforces `inv-checker-1..3` for promote, quarantine, and retire. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` enforces `TrustRank` separation in `ReplayTapeV2` and checker promotion. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks justify quarantine-first defense against check eviction. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` informs graduation from repeated review catches to reusable checkers. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `adopt` | [verification](../research/verification.md) | Hardened checker testing grounds `TwoHalvesLivenessReceipt` validation. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Property-based testing guides `proptest` fuzzing of unified `ReplayTapeV2` codecs. |

## Cross-References

* [RFC-H1C: Lane 1 Wasm Checkers and Gated OCC](../design/checkers.md)
* [HAVO Umbrella](../design/havo.md)
* [ADR-0041: Kernel Schema Ladder](./0041-schema.md)
* [ADR-0045: Lexicographic HAVO and Lane 0 Checkers](./0045-attention.md)
* [ADR-0049: Speculative Drafts and Dream Worker](./0049-speculate.md)
