# ADR-0041: Kernel Schema Ladder

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2026-12-30`
* **Scope:** `PRAGMA user_version` history of `srx-kernel.db` (`crates/srx-store`)

## Context

The first freeze text planned four schema versions, one for each release from `v0.1.0` to `v0.4.0`. It planned `46` tables at `user_version = 1`.

The code now has `25` versions. `KERNEL_SCHEMA_VERSION` is `25`, and a new database holds `99` tables. Issue `#1492` asks for one record that agrees with the code.

This ADR records the shipped code. It does not change the code.

## Decision

The kernel schema contract is the forward-only ladder `1..25` in `crates/srx-store/src/ddl.rs`. The code does not squash the ladder into one baseline.

| `user_version` | Tables added | Total | Change | Source |
| ---: | ---: | ---: | :--- | :--- |
| `1` | `46` | `46` | Base kernel tables | [kernel.md](../specs/kernel.md) |
| `2` | `6` | `52` | Bot, taste, edit intent, loop, and usage tables; new columns on `resource_grants` and `llm_accounts` | [kernel.md](../specs/kernel.md) |
| `3` | `1` | `53` | `sync_queue` | [kernel.md](../specs/kernel.md) |
| `4` | `4` | `57` | Cache ledger, cloud lease, and debug tables | [kernel.md](../specs/kernel.md) |
| `5` | `5` | `62` | Plugin trust tables | [ADR-0015](./0015-plugin.md) |
| `6` | `2` | `64` | Air-gap receipt and quarantine tables | [ADR-0017](./0017-airgap.md) |
| `7` | `1` | `65` | `mesh_peer_trust`; lease origin on `resource_grants` | [ADR-0022](./0022-mesh.md) |
| `8` | `1` | `66` | `org_policy_state` | `ddl.rs` |
| `9` | `1` | `67` | `llm_account_quota_state` | [ADR-0030](./0030-quota.md) |
| `10` | `0` | `67` | New columns on `sessions` and `diff_annotations` | `ddl.rs` |
| `11` | `1` | `68` | `ptc_checkpoints` | [ADR-0032](./0032-codemode.md) |
| `12` | `9` | `77` | Roam parity tables | [roam.md](../design/roam.md) |
| `13` | `1` | `78` | `worktree_leases` | [ADR-0034](./0034-rings.md) |
| `14` | `2` | `80` | `replay_turns_v2` and `shadow_outbox` | [ADR-0038](./0038-frontier.md) |
| `15` | `4` | `84` | Review unit, dismissed feedback, semantic conflict, and eval run tables | [ADR-0040](./0040-convergence.md) |
| `16` | `1` | `85` | `review_unit_proofs` | [review.md](../design/review.md) |
| `17` | `2` | `87` | `contract_batches` and `contract_batch_repos` | [contracts.md](../design/contracts.md) |
| `18` | `1` | `88` | `best_effort_acknowledgments` | `ddl.rs` (`371d9e53e`) |
| `19` | `1` | `89` | `incident_reproducers` | [repro.md](../design/repro.md) |
| `20` | `2` | `91` | `wakeup_rules` and `wakeup_windows` (plus `plan_exec_links`, `local_automations`, and `worktree_ports` columns) | [multica.md](../design/multica.md), [ADR-0044](./0044-multica.md) |
| `21` | `3` | `94` | `havo_attention_rollups`, `taste_priors`, and `taste_event_dedup` (plus `trg_org_policy_state_taste_monotonic`) | [attention.md](../design/attention.md), [ADR-0045](./0045-attention.md) |
| `22` | `1` | `95` | `scheduled_grants` | [ingress.md](../design/ingress.md), [ADR-0046](./0046-ingress.md) |
| `23` | `1` | `96` | `scheduled_grant_daily_spend` (plus `spend_reservations` table-swap and `trg_scheduled_grants_monotonic`) | [ingress.md](../design/ingress.md), [ADR-0046](./0046-ingress.md) |
| `24` | `1` | `97` | `speculative_prebuilds` | [speculate.md](../design/speculate.md), [ADR-0049](./0049-speculate.md) |
| `25` | `2` | `99` | `checker_library_stats` and `symbol_edit_leases` | [checkers.md](../design/checkers.md), [ADR-0050](./0050-checkers.md) |
| `26` | `3` | `102` | `delegated_envelopes`, `ratification_proposals`, and `a2a_contract_negotiations` (plus `trg_org_policy_state_delegated_monotonic`) | [envelopes.md](../design/envelopes.md), [ADR-0052](./0052-envelopes.md) |
| `27` | `3` | `105` | `lora_adapters`, `evolution_candidates`, and `search_value_budgets` (plus `trg_org_policy_state_evolution_monotonic`) | [evolution.md](../design/evolution.md), [ADR-0053](./0053-evolution.md) |

### Open and Migration Behavior

* A new database runs all DDL in one transaction and sets `user_version = 27`.
* A database at `1..26` first gets one backup file, `<db>.pre-v27.bak`. Then each version step runs in its own transaction.
* A failed step restores the backup.
* The store refuses a `user_version` above `27`.
* There is no downgrade migration.

### Release Labels

The `ddl.rs` comments give `v0.2.0`, `v0.3.0`, and `v0.4.0` labels to versions `2`, `3`, and `4`. These labels do not gate the DDL. Each build creates all `105` tables.

### Other Stores

`srx-audit.db` stays frozen at `user_version = 1`. This ADR does not change the version of another store.

## Consequences

* A new kernel schema change adds version `26`. It does not edit the DDL of an earlier version.
* The `46`-table count is the content of version `1`. It is not the size of a new database.
* A squash before the first release tag needs a new ADR.

## Verification

* `cargo test -p srx-store --test v2_migration` checks the version, the table count, the backup, and the downgrade refusal.
* `cargo test -p srx-store --test quota_pool_v9` checks the version `8` to `9` step.
* `cargo test -p srx-store --test kernel_v21` checks the version `20` to `21` step, `CHECK` constraints, and trigger monotonicity.
* `cargo test -p srx-store --test taste_priors` checks `taste_priors`, `taste_event_dedup`, and `org_policy_state` reset epochs.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This ADR |
| :--- | :--- | :--- | :--- |
| [`2612.18011v1`](https://arxiv.org/abs/2612.18011v1) | `threat` | [orchestration](../research/orchestration.md) | Ad-hoc write sequences cause crash bugs. Each migration step uses one transaction and a backup. The paper does not study SQLite migrations. |
