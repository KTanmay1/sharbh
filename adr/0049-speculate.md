# ADR-0049: Speculative Drafts, Fail-Closed AC Power Gate, and Bounded Dream Worker (`RFC-H1B`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2026-12-31`
* **Scope:** `EXT_CAP_SPECULATE_V1`, `DREAM` range `0x0BE0..=0x0BE3`, `KERNEL_V24_DDL` (`97` tables), `PowerSourceProbe`, `inv-speculate-1..4`, `"srx_speculate_v1"` audit `ext_jcs`, `srx-dream --serve`, `srx-telemetry` counters, `srxd` lane isolation, `srx speculate` CLI, `srx diag top`, and `0 B JS` `srx-web` `/speculate` UI (`srx-proto`, `srx-sys`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-dream`, `srx-telemetry`, `srxd`, `srx`, `srx-web`).

## Context

[design/speculate.md](../design/speculate.md) (`RFC-H1B`) defines opt-in local speculative pre-builds for idle, AC-powered hosts inside the frozen `44`-crate Track A workspace.

Developers wait when an agent builds and verifies the next approved `plan/` item on demand. Naive background builds drain batteries, contend with foreground typing, risk silent cloud token charges, or mix disposable drafts into `shadow_outbox`. Because `ADR-0046` already advanced `srx-kernel.db` to `KERNEL_V23_USER_VERSION = 23` (`96` tables), `RFC-H1B` lands additively as `KERNEL_V24_DDL` (`97` tables).

## Decision

1. **Disjoint wire contract (`0x0BE0..=0x0BE3`, `EXT_CAP_SPECULATE_V1`):** Negotiate `EXT_CAP_SPECULATE_V1 = "speculate_v1"` inside `EXT_TAG_CAP_EXT_V2` (`0x0009`), spending `0` primary `CapFlags` bits (`52/64` remain used). Allocate `CMD_SPECULATE_DRAFT_LIST` (`0x0BE0`), `CMD_SPECULATE_DRAFT_OPEN` (`0x0BE1`), `CMD_SPECULATE_DRAFT_DISCARD` (`0x0BE2`), and `CMD_SPECULATE_FREEZE` (`0x0BE3`) inside the reserved `DREAM` range (`0x0BE0..=0x0BFF`).
2. **Additive `KERNEL_V24_DDL` (`97` tables) isolated from `shadow_outbox`:** Add `STRICT` table `speculative_prebuilds` (without `IF NOT EXISTS` so corrupt pre-existing schemas roll back) and `idx_speculative_prebuilds_workspace_state`. Manage evidence pins transactionally in `cas_pins` (`owner_kind = "speculate_draft"`). Register `speculative_prebuilds` as `TableRewindClass::Rewindable` in `partitions.rs`. Keep `shadow_outbox` strictly for trapped non-reversible outbound calls.
3. **Fail-closed `PowerSourceProbe` inside `srx-sys::hardware`:** Keep `#![forbid(unsafe_code)]`. Add `is_speculation_power_admitted`, `PowerSourceProbe`, and `NativePowerSourceProbe` wrapping existing `RawPowerState`, `RawProbeStatus`, and `detect_host_probes()`. Admit only `(RawPowerState::Ac, RawProbeStatus::Live)` by default; require explicit `allow_headless_mains = true` for `(Unknown, Unsupported)`.
4. **Cedar deny-wins invariants (`inv-speculate-1..4`):** Add `SpeculatePolicyContext` and four actions (`SpeculatePlanItem`, `SpeculateDraftOpen`, `SpeculateDraftDiscard`, `SpeculateFreeze`). Require opt-in, AC power, and unfrozen `'speculate:drafts'` scope (`inv-speculate-1`), `OperatorSigned` plan digest and `AirgapLocal` (`inv-speculate-2`), cloud spend within cap defaulting to `0` (`inv-speculate-3`), and human operator principals for open, discard, and freeze (`inv-speculate-4`). Leave `inv-3e-plan-dispatch-*` untouched.
5. **Bounded `srx-dream --serve` worker and telemetry:** Extend `crates/srx-dream/src/rules.rs` with `SpeculateIdleConfig`, `check_speculate_admission`, and `run_speculate_serve_tick` enforcing `BackgroundIo` (`0`), `<= 2` compile leases, `<= 12_288 MiB` RAM, `>= 50 ms` input idle, and `SRX_SAFE_MODE=1` disablement. Add lock-free atomic counters (`speculative_evictions_total`, `ac_power_skips_total`, `speculative_drafts_ready_total`, `speculative_drafts_opened_total`) in `crates/srx-telemetry/src/speculate.rs`.
6. **Isolated `srxd` lanes and frozen `srx-audit.db` `v1` namespace:** Route `0x0BE0` to `Lane::Review`, `0x0BE1..=0x0BE2` to `Lane::Serial`, and `0x0BE3` to `Lane::Control` (`< 5 s` emergency freeze). Enforce `HEAD`-drift silent eviction and monotonic `org_policy_state` epochs on `'speculate:drafts'`. Record lifecycle audits under `"srx_speculate_v1"` (`<= 2048` bytes) in `audit_events.ext_jcs` via `AuditStore::append_idempotent`.
7. **CLI and zero-JS Web surfaces:** Ship `srx speculate <list|open|discard|freeze>` (honoring `--safe-mode` and `SRX_SAFE_MODE=1`), `srx diag top` live counters, and `0 B JS` `srx-web` `GET /speculate` (`DOCUMENT_CSP`, `script-src 'none'`) with CSRF-protected `POST /speculate/freeze`, `POST /speculate/<id>/open`, and `POST /speculate/<id>/discard`.

## Consequences

* **Positive:** Adds opt-in local speculative pre-builds with `0` new Track A crates (`44` unchanged), `0` new external Cargo dependencies, `0` upward `L0`–`L4` edges, `0` primary `CapFlags` bits spent, and `srx-audit.db` frozen at `user_version = 1`.
* **Trade-off:** Battery-only laptops, `Unsupported` power probes, and rapidly drifting branches skip speculation by default and incur zero wasted compute or cloud cost.
* **Deferred:** `Lane 1` `.wasm` checker lifecycle, `ReplayTapeV2` unification, and symbol-level OCC remain scoped to `RFC-H1C` ([checkers.md](../design/checkers.md)).

## Alternatives Considered

* **Store speculative drafts inside `shadow_outbox`:** Rejected; mixes reversible build artifacts with trapped non-reversible outbound tool calls.
* **Reuse `DispatchPlanTask` and relax `inv-3e`:** Rejected; weakens human-only task dispatch boundaries.
* **Create `crates/srx-sys/src/power.rs` with unsafe OS FFI:** Rejected; duplicates `srx-sys::hardware` and breaks `#![forbid(unsafe_code)]`.
* **Allow battery or paid cloud speculation by default:** Rejected; causes battery drain and unexpected metered spend.

## Exit Trigger

Revisit this ADR when:

* `RFC-H1` soak telemetry shows draft discard rates staying below `60%` and idle CPU overhead below `15%`.
* Headless server deployments require signed workspace policy defaults for `allow_headless_mains`.

## Implementation Receipts

* **Wave 1 (`01e444d71`):** `srx-proto` (`EXT_CAP_SPECULATE_V1`, `0x0BE0..=0x0BE3`, `speculate.rs`, `speculate_wire.rs`), `srx-sys` (`PowerSourceProbe`, `NativePowerSourceProbe`, `is_speculation_power_admitted`), `srx-policy` (`SpeculatePolicyContext`, `SpeculatePlanItem`, `SpeculateDraftOpen`, `SpeculateDraftDiscard`, `SpeculateFreeze`, `inv-speculate-1..4`, `speculate_policy.rs`), `srx-kernel` (`SpeculateExtV1`, `2048 B`), and `srx-store` (`KERNEL_V24_DDL` `97` tables, `partitions.rs`, `speculate.rs`, `audit_db.rs` promoting `srx_speculate_v1`, `23` test version pins).
* **Wave 2 (`65e0899a9`):** `srx-dream` (`SpeculateIdleConfig`, `check_speculate_admission`, `run_speculate_serve_tick`, `--serve` CLI honoring `SRX_SAFE_MODE=1`) and `srx-telemetry` (`SpeculateTelemetryCounters`, `SpeculateMetricsSnapshot`).
* **Wave 3 (`0ed44915f`):** `srxd` (`rpc_lanes.rs` routing, `DAEMON_EXT_CAPS_V2`, `speculate.rs`, `speculate_rpc_e2e.rs`).
* **Wave 4A (`3c61bb6ca`):** `srx` (`speculate.rs`, `DiagAction::Top` counters) and `srx-web` (`0 B JS` `GET /speculate`, CSRF POST routes, `speculate_web_e2e.rs`).
* **Verification:** `speculate_wire` (`2/2`), `srx-proto --no-default-features`, `srx-sys hardware` (`16/16`), `speculate_policy` (`2/2`), `srx-policy --lib` (`78/78`), `srx-kernel --lib audit`, `srx-store --lib` + `schema_freeze` + `kernel_v23`, `srx-dream` (`10+1+9+4+4`), `srx-telemetry` (`6+1+2+5+1+4+3`), `srxd --lib rpc_lanes` (`8/8`), `speculate_rpc_e2e` (`2/2`), `speculate_web_e2e` (`1/1`), `srx --bins` (`342/343`; 1 unrelated pre-existing `open_cli` Windows backslash test later fixed in `c57561030`), `clippy -- -D warnings` (0 warnings on touched crates; 2 pre-existing errors in untouched `srx/src/archive.rs` and `srx/src/notes.rs`), and `cargo xtask arch check --strict` (`mapped=44 upward_ratcheted=0 new_violations=0 forbidden=0`).

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Micro-kernel isolation keeps `srx-dream` outside `L0` `srxd` RSS bounds. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policies enforce `SpeculatePlanItem` and `inv-speculate-1..4`. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` separates `OperatorSigned` plan digests from untrusted workspace inputs. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` supports lightweight background rule extraction under strict idle gates. |

## Cross-References

* [RFC-H1B: Speculative Drafts](../design/speculate.md)
* [HAVO Umbrella](../design/havo.md)
* [ADR-0041: Kernel Schema Ladder](./0041-schema.md)
* [ADR-0045: Lexicographic HAVO and Lane 0 Checkers](./0045-attention.md)
* [ADR-0046: Edge Ingress and ScheduledGrantV1](./0046-ingress.md)
