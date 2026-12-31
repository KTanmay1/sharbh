# ADR-0047: Retain WebGL2 Games with Verified Engineering Narrative and References

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Proposed
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2026-12-31`
* **Scope:** `Trika` web portals (`sharbh`, `shulni`, `prangri`), `tools/srx-site`, `tools/srx-flagship`, `tools/srx-arcade`, `crates/sn-site`, `crates/pn-site`, and `GameNarrativeRecord` build-time validation (keeps `adr/0013-arcade.md`, `design/flagship.md`, `design/arcade.md`, and `design/optics.md` active)

## Context

Earlier drafts proposed removing the `*-flagship*` and `*-arcade*` WebGL2 games.
The maintainer confirmed that these games remain required as interactive concept trainers across `sharbh`, `shulni`, and `prangri`.
However, generic titles and arcade-only descriptions hide the real engineering subsystems that each game models.
They also omit direct links to specifications, ADRs, core principles, workspace crates, research papers, and live `*-island` studios.

`adr/0047-studios.md` keeps its sequential slot before `adr/0048-twin.md`.
`adr/0013-arcade.md`, `design/flagship.md`, `design/arcade.md`, and `design/optics.md` remain active.

See [design/games.md](../design/games.md) for the narrative schema, reference rules, and phased plan.

## Decision

1. **Retain all WebGL2 games:** Keep all `*-flagship*` (`40` in `sharbh` including Wave `34` `lift`, `38` in `shulni`, `38` in `prangri`) and `*-arcade*` (`6` per repository) games live alongside the three `*-island` studios and `sharbh`'s `8` pure-CSS drills.
2. **Require a `GameNarrativeRecord` for every game:** Map each game's mechanics and hazards to real subsystems, invariants, specs (`specs/*.md`), ADRs (`adr/NNNN-*.md`), core principles (`principles/P-01..P-15`), workspace crate anchors, verified `research/catalog.yaml` DOIs, and a live `*-island` studio or CLI proof CTA (`srx verify drill`, `srx demo`).
3. **Validate references at build time:** Implement `validate_flagship_narratives` in `tools/srx-site` (and mirror it in `crates/sn-site` and `crates/pn-site`). Fail the build and tests if any game lacks a narrative record or contains a broken reference.
4. **Preserve honesty labels and security airlocks:** Keep the `Interactive Concept Trainer · Not a Runtime Benchmark` pill, route-scoped CSP airlocks, SHA-256 SRI pins, and existing byte caps unchanged.

## Consequences

* All `134` WebGL2 game surfaces stay live and teach verifiable product concepts instead of generic arcade themes.
* Broken spec, ADR, principle, crate, or paper links fail CI before deployment.
* `srx-flagship` and `srx-arcade` remain active with zero deletion of game crates or assets.
* `Tantrh/mandrh` adopts the same narrative contract in a separate follow-up PR.

## Verification

* `cargo xtask docs sync && cargo xtask docs check && cargo xtask research check`.
* `cargo fmt --manifest-path tools/srx-site/Cargo.toml -- --check` and `cargo clippy --manifest-path tools/srx-site/Cargo.toml --all-targets -- -D warnings`.
* `cargo test --manifest-path tools/srx-site/Cargo.toml --test hardening` and restored game integration tests.
* In Phase `1` (implemented in `tools/srx-site/src/learn_narratives.rs`), `validate_flagship_narratives` checks all `40` flagship and `6` arcade titles in `sharbh`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Decision |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` policy semantics ground containment narratives and `srx-policy` references in game briefs. |
| [`10.1109/proc.1975.9939`](https://doi.org/10.1109/proc.1975.9939) | `baseline` | [security](../research/security.md) | Saltzer and Schroeder least privilege grounds route-scoped CSP airlocks and defense-in-depth game mappings. |
| [`10.1145/1476589.1476628`](https://doi.org/10.1145/1476589.1476628) | `adopt` | [editor](../research/editor.md) | Miller response-time bounds ground latency-budget narratives and `0 Hz` idle studio links. |
| [`10.1109/tvcg.2009.113`](https://doi.org/10.1109/tvcg.2009.113) | `adopt` | [editor](../research/editor.md) | Machado CVD matrices ground accessibility controls and optics references across `prangri` games. |
