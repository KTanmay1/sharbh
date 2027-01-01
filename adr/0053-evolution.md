# ADR-0053: Off-Box GPU LoRA Adaptation, Value Ranking, and Non-Widening Evolution (`RFC-H3`)

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2027-01-01`
* **Scope:** `EXT_CAP_EVOLUTION_V1`, `DREAM` range `0x0BE4..=0x0BE9`, `KERNEL_V27_DDL` (`105` tables), `inv-evolution-1..5`, `"srx_evolution_v1"` audit `ext_jcs`, off-box `>= 64 GiB` GPU LoRA dispatch, `ChangeValueRanker` (`SearchUsdCap <= 2x`), `cedar_smt` non-widening proof, `>= 64`-canary gate, `srxd` `Lane::Control` freeze, `srx evolution` CLI, `srx diag top` counters, and `0 B JS` `srx-web` `/evolution` UI (`srx-proto`, `srx-policy`, `srx-kernel`, `srx-store`, `srx-telemetry`, `srx-remote`, `srx-llm`, `srx-agent`, `srx-verify`, `srx-oracle`, `srx-dream`, `srxd`, `srx`, `srx-web`).

## Context

[design/evolution.md](../design/evolution.md) (`RFC-H3`) defines three Horizon-3 self-improvement capabilities inside the frozen `44`-crate Track A workspace:

1. Nightly per-repo LoRA adaptation confined strictly to off-box `>= 64 GiB` GPU hosts (`P-13`).
2. Guided multi-branch search via `ChangeValueRanker` under `SearchUsdCap <= 2x` single-shot spend.
3. Non-widening agent population evolution gated by `cedar_smt` proofs and `Zone 0/Zone 1 Lock`.

Because `ADR-0052` advanced `srx-kernel.db` to `KERNEL_V26_USER_VERSION = 26` (`102` tables), `RFC-H3` lands additively as `KERNEL_V27_DDL` (`105` tables).

## Decision

1. **Disjoint wire contract (`0x0BE4..=0x0BE9`):** Negotiate `EXT_CAP_EVOLUTION_V1 = "evolution_v1"` inside `EXT_TAG_CAP_EXT_V2` (`0x0009`). Spend `0` primary `CapFlags` bits. Allocate `0x0BE4..=0x0BE9` in the reserved `DREAM` range (`0x0BEA..=0x0BFF` stays free). Append `"evolution"` to `ALLOWED_FREEZE_SCOPES`.
2. **Additive `KERNEL_V27_DDL` (`105` tables):** Add `STRICT` tables `lora_adapters` (`NonRewindable`), `evolution_candidates` (`NonRewindable`), and `search_value_budgets` (`Rewindable`) without `IF NOT EXISTS`. Add `trg_org_policy_state_evolution_monotonic` on `'evolution:global'`. Pin digests transactionally in `cas_pins` under `lora_adapter` and `evolution_candidate`.
3. **Resolved policy decisions (`OQ-H3-1..3`):** Permit LoRA weight transport only over `MtlsArtifactStore` or `OciRegistry`, and block `SelfHostedIrohRelay` (`OQ-H3-1`). Require `MIN_LORA_CANARY_CORPUS_SIZE = 64` synthetic canaries with `0` leaks (`OQ-H3-2`). Retain `LORA_ROLLBACK_RETENTION_GENERATIONS = 2` superseded adapter generations in off-box CAS (`OQ-H3-3`).
4. **Cedar deny-wins invariants (`inv-evolution-1..5`):** Block `AirgapLocal`, low-trust (`< 3`), and frozen `LoraJobSubmit` in `inv-evolution-1`. Require canary pass, `>= +500` bp `pass^3` delta, and a human declassification receipt for `PromoteLoraAdapter` in `inv-evolution-2`. Block rankers from emitting `Verified` or reading holdouts in `inv-evolution-3`. Require `cedar_smt` proof, `Zone 0/1` hash match, and `source_min_trust_rank >= 3` in `inv-evolution-4`. Restrict evolution control actions to human operators in `inv-evolution-5`.
5. **Runtime seams with zero upward links:** Enforce provenance in `srx-telemetry::distill`, VRAM and transport checks in `srx-remote::dispatch`, constant-time `base_model_sha256` mounting in `srx-llm::lora`, `EMITS_VERIFIED = false` and `<= 2x` budget pruning in `srx-agent::runtime`, non-widening proof reuse in `srx-verify::cedar_smt`, canary gating and holdout denial in `srx-oracle::barrier`, and non-amplifying candidate validation in `srx-dream::worker`. Keep `srxd` free of `srx-verify` and `srx-cluster` dependencies.
6. **Fast `Lane::Control` freeze, CLI, and `0 B JS` Web UI:** Route `CMD_EVOLUTION_FREEZE` (`0x0BE9`) to `Lane::Control` so emergency freeze finishes under `5 s` while `Lane::Review` is saturated. Record lifecycle events under `"srx_evolution_v1"` (`<= 2048` bytes) in frozen `srx-audit.db` `v1`. Add `srx evolution <lora-submit|lora-list|lora-promote|list|promote|freeze>`, `srx diag top` counters (`evolution_frozen`, `lora_adapters_total`), and `0 B JS` `srx-web` `GET /evolution` (`STATIC_NO_JS_CSP`) with CSRF-protected `POST /evolution/freeze`.

## Consequences

* **Positive:** Ships off-box GPU LoRA contracts, heuristic value ranking, non-widening evolution gates, and `< 5 s` rollback inside `44` Track A crates with `0` new external Cargo dependencies, `0` upward `L0`–`L4` edges, `0` primary `CapFlags` bits spent, and `srx-audit.db` frozen at `user_version = 1`.
* **Trade-off:** Live activation on production GPU fleets still waits for `H1 -> H2` and `H2 -> H3` exit gates (`>= 500` clean trajectories and `>= +5 pp` `pass^3` on held-out `srx-oracle`).

## Verification

* Commit `ec0cd93ef`: `srx-proto` `evolution_wire` (`2/2`), `srx-policy` `evolution_policy` and `policy`, `srx-kernel` `audit`, `srx-store` (including `kernel_v27`), `clippy -D warnings`, and `cargo tree` check.
* Commit `6172bd434`: unit tests across `srx-telemetry`, `srx-remote`, `srx-llm`, `srx-agent`, `srx-verify`, `srx-oracle`, and `srx-dream`, `clippy -D warnings`, and `srx-xtask arch check --strict`.
* Commit `2c1cd1df1`: `srxd` `rpc_lanes` (`8/8`) and `evolution_rpc_e2e` (`2/2`, including `< 5 s` `Lane::Control` freeze under saturated `Lane::Review`), `srx` `evolution` CLI tests, `srx-web` `evolution_web_e2e`, `clippy -D warnings`, `srx-xtask arch check --strict`, and zero `srx-verify`/`srx-cluster` deps in `srxd`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`2505.10978v3`](https://arxiv.org/abs/2505.10978v3) | `validate` | [agents](../research/agents.md) | `GiGPO` informs anchor-state exports for scrubbed `ReplayTapeV2` distillation. |
| [`2509.21240v3`](https://arxiv.org/abs/2509.21240v3) | `validate` | [agents](../research/agents.md) | `Tree-GRPO` guides `parent_turn_id` prefix-shared fork rollouts in guided search. |
| [`2503.14476v2`](https://arxiv.org/abs/2503.14476v2) | `baseline` | [agents](../research/agents.md) | `DAPO` supplies the open RLVR baseline for off-box `v0.4.0+` training hosts. |
| [`2503.20783v2`](https://arxiv.org/abs/2503.20783v2) | `validate` | [agents](../research/agents.md) | `Dr. GRPO` informs token-efficiency scoring alongside `pass^3`. |
| [`2510.11967v1`](https://arxiv.org/abs/2510.11967v1) | `adopt` | [agents](../research/agents.md) | `FoldGRPO` backs compact handoff packets across `CouncilRuntime` search branches. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` informs off-box immutable KV fork reuse. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` supports baseline comparison against zero-gradient rules before LoRA spend. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks motivate `LocalOracleBarrier` and `inv-evolution-3`. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policies enforce `inv-evolution-1..5` and non-widening proofs. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` enforces `source_min_trust_rank >= 3` and `trust_rank <= min(sources)`. |

## Cross-References

* [RFC-H3: Off-Box GPU LoRA Adaptation and Non-Widening Evolution](../design/evolution.md)
* [HAVO Umbrella](../design/havo.md)
* [ADR-0041: Kernel Schema Ladder](./0041-schema.md)
* [ADR-0052: Delegated Policy Envelopes](./0052-envelopes.md)
