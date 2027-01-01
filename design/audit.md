# First-Party Clean-Room Rewrite Design Consolidated Review Report

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2027-01-01
* **Version:** `0.0.1`
* **Status:** Resolved in [rewrite.md](./rewrite.md) (`27` `PROPOSE FIX` applied; `M-03` resolved via first-party `sn-site` module; reconciled to `origin/main` with `Tantrh` org, `tools/srx-*`, `adr/NNNN-rewrite.md` (`ADR-0052+`), Stage `0b` landed, and `20` Class 3 `MIT` palettes)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Rewrite Design](./rewrite.md) | [Core Principles](../principles/README.md) | [Sovereignty Defense](./sovereignty.md) | [Room A Corpus](./labs.md) | [ADR Index](../adr/README.md) | [Shulni](https://github.com/Tantrh/shulni) | [Prangri](https://github.com/Tantrh/prangri) | [Mandrh](https://github.com/Tantrh/mandrh)

---

## Review Verdict and Scope

* **Target Document:** [design/rewrite.md](./rewrite.md) (`431` lines at review time).
* **Semantic Split:** `FeatureRange` covers lines `1..341`; `DetailedRange` covers lines `342..431`.
* **Verdict:** **Request Changes** — `10` Blockers, `10` Majors, and `8` Nits after deduplication across 10 independent Goldfish runs.
* **Key Takeaway:** The root goal (stop net-new `Zone 2` executable code and bound linked dependency growth) survives scrutiny. The current draft fails readiness on `vendor/zed-font-kit`, `Option A` parser bloat, dynamic/wall-clock metrics in `validate`, Stage 0 circularity, `ExitClass::Custody` conflation, and factual drift against live manifests.

### Reviewer Status

| Stage | Reviewer | Scope | Status |
| :--- | :--- | :--- | :--- |
| Stage 5 | `egm-zoom-out` | Full file (`1..431`) | completed |
| Stage 5 | `egm-inventive-catalyst` | Full file (`1..431`) | completed |
| Stage 6 | `egm-comprehension` | Full file alone (no context, no standard) | completed |
| Stage 7 | `egm-design` | `FeatureRange` (`1..341`) | completed |
| Stage 7 | `egm-structural` | `FeatureRange` (`1..341`) | completed |
| Stage 7 | `egm-style` | `FeatureRange` (`1..341`) | completed |
| Stage 8 | `egm-zoom-out` | Full file + Stages 5–7 reports | completed |
| Stage 9 | `egm-implementation-readiness` | `DetailedRange` (`342..431`) | completed |
| Stage 9 | `egm-codebase-details` | `DetailedRange` (`342..431`) + live code | completed |
| Stage 9 | `egm-style` | `DetailedRange` (`342..431`) | completed |

---

## Stage 6 Comprehension Paraphrase (Document Alone)

The `egm-comprehension` reviewer read [design/rewrite.md](./rewrite.md) with zero external context and produced these two summaries verbatim.

### Paraphrase: Feature Specification (Lines 1-341)
Lines 1-341 propose amending principle `P-01` and deploying a cross-repository CI gate called the Composite Surface Ratchet across four repositories (`Sharbh`, `Shulni`, `Prangri`, `Mandrh`) to immediately stop net-new `Zone 2` copied or vendored executable code while curbing unratcheted growth in linked third-party dependencies. External dependencies are classified into four `ExitClass` lanes (`RoiRewrite`, `DisposableShim`, `Engine`, `Custody`) alongside a split between permanent Open Protocol Standards and replaceable crate implementations, plus explicit non-veto carve-outs so `P-01` does not override `P-06` or `P-12`. A zero-dependency pure-Rust checker (`crates/srx-xtask/src/ratchet.rs`, Option A) parses `.srx/ratchet.yaml`, `cargo metadata`, `Cargo.lock` v4, and `REUSE.toml` against a git `<base-ref>` to block bloat, `REUSE.toml` attribution laundering, parent-escaping Cargo paths, `allow-git` entries, and expired ignores while auto-passing swaps that reduce net risk mass. Rollout happens in two stages: Stage 0 normalizes existing `Tantrh/` URL drift, `deny.toml` mismatches, attribution issues, stale doc counts, and CI coverage gaps; Stage 1 ratifies the `P-01` amendment ADR and switches centralized `SharbhDev/.github` `reusable-provenance.yml` ratchet checks to blocking. The design exists because a seven-lens EGM audit found un-scanned excluded/site manifests, `Zone 2` attribution laundering risks, constitutional/taxonomy collisions, missing crypto/ABI/engine swap safety contracts, live cross-repo drift, and zero pure-Rust ratchet enforcement.

### Paraphrase: Implementation Plan (Lines 342-431)
Lines 342-431 detail 17 file-change batches executed inside dedicated worktrees under `~/Knowledge/worktrees/`, completing Stage 0 before Stage 1. Stage 0 (items 1-11) migrates `mandrh` in `.gitmodules` and root `Cargo.toml` `exclude`, extends `crates/srx-xtask/src/validate.rs` and `.github/CODEOWNERS`, updates `deny.toml` and sibling repos (`shulni`, `prangri`, `mandrh`) including replacing `Lucide` `ISC` SVGs in `prangri/crates/pn-site`, relicenses `brand/community/monokai.toml` to `Apache-2.0`, reconciles stale counts in docs and `vendor/zed-font-kit/Cargo.toml`, and enables blocking `cargo-deny` across all enumerated manifests (removing `continue-on-error: true` from `track-b-sn` license/ratchet checks). Stage 1 (items 12-17) creates and registers `adr/003x-rewrite.md`, updates `principles/cleanroom.md`, `principles/README.md`, `.agents/rules/sharbh.md`, rendered rule files, and `DEFERRED.md`, creates `.srx/ratchet.yaml` in all four repos, implements `crates/srx-xtask/src/ratchet.rs` plus `tests/ratchet.rs`, trims `vendor/gpui_platform_apple/Cargo.toml` `image` features from 15 to 3, and retires `vendor/zed-font-kit/` behind a `< 150 LOC` `crates/srx-font/src/sysfonts.rs` scanner. Verification runs `cargo test` for `srx-xtask` and `srx-font`, negative ratchet assertions, `cargo clippy -- -D warnings`, `cargo xtask validate`, `cargo xtask ratchet check --base origin/main`, `cargo deny --all-features check` across every manifest, `reuse lint`, doc sync/check, and agent rule render/check.

---

## Consolidated Action Items by Priority

### Blockers (`B-01` through `B-10`)

* **`B-01` — Broken `vendor/zed-font-kit` retirement and `gpui_platform_apple` freeze contradiction:** `crates/srx-ui/Cargo.toml:41-43` enables `gpui_platform` feature `font-kit`, and `vendor/gpui_platform_apple/src/text_system.rs:25-33` and `open_type.rs:24,59` call `font_kit` directly (`FontKitFont`, `SystemSource`, `MemSource`, `Handle`, `font.native_font()`). `crates/srx-font` is an excluded zero-dependency tool crate (`Cargo.toml:52`), and `sfnt.rs` drops `encoding_id`/`language_id` with no `.ttc` or `OS/2` support. Removing `[patch.crates-io]` `zed-font-kit` re-pulls banned `MPL-2.0` `dwrote` and `option-ext`. *Fix:* Keep `vendor/zed-font-kit` frozen under `ExitClass::DisposableShim`, delete Item 17 (`sysfonts.rs`), and trim `vendor/gpui_platform_apple` `image` features (`14` codecs plus `rayon`) only after verifying callers (reconcile `design/canvas.md` no-edit note).
* **`B-02` — Self-contradictory and unimplementable `Option A` ratchet parser:** The YAML example uses a flow sequence (`wrappers: [iroh, ...]`) banned by the parser rule. Neither `cargo metadata --format-version 1` nor `Cargo.lock` v4 exposes `unsafe` usage inside transitive crates. `Cargo.lock` v4 parsing duplicates `cargo metadata`. `--locked` fails on lockfile-less `fuzz/`, `vendor/gpui_platform_apple/`, and `vendor/zed-font-kit/`. The binary `capture_cargo_stdout` helper in `crates/srx-xtask/src/main.rs:733-790` (`8 MiB`) is private and inaccessible from `lib.rs` / `ratchet.rs` / `tests/ratchet.rs`. *Fix:* Switch to `.srx/ratchet.toml` (one minimal TOML reader, ADR exception), reuse `package::run_cmd_bounded` (`16 MiB` cap), `dispatch::read_regular_utf8_capped`, and `release::parse_semver`, drop `transitive_unsafe_crates` and redundant `Cargo.lock` v4 parsing from v1, specify per-manifest `--offline --locked` vs. lockfile-less handling, and define `--filter-platform` / edge-kind separation.
* **`B-03` — Dynamic metrics, wall-clock `review_after`, and invalid `deny.toml` keys:** `shipped_binary_kib`, `cold_compile_secs`, and `srxd_idle_rss_mib` cannot run inside a `< 2 s` offline `cargo xtask validate` check and flake across CI runners. Failing `validate` on `system_date > review_after` breaks historical release tags and `git bisect`. `cargo-deny` v0.18+ rejects custom `review_after` / `sunset_version` keys inside `deny.toml`. *Fix:* Split into `static_graph` (offline, deterministic, `VERSION >= sunset_version` in `validate`) and `dynamic_artifact` (release/nightly CI jobs). Keep `deny.toml` pure valid `cargo-deny` config; run `review_after` strictly on scheduled CI / tip of `main`.
* **`B-04` — Over-engineered anti-laundering and contradictory provenance receipt:** `{spec_hash, oracle_hash, session_receipt}` has no file path, format, signature, or verifier, and contradicts Item 17 deleting `vendor/zed-font-kit/` without a receipt. Full-repo `crates/**` substring scanning causes false positives and misses non-`crates/` trees. *Fix:* Switch `REUSE.toml` `crates/**` from `precedence = "override"` to `precedence = "closest"` (or non-overlapping globs) so `reuse lint` fails natively on deleted annotations. Replace the receipt subsystem with a base-ref `.srx/ratchet.toml` check: removing an entry from `zone2_code_paths` requires an accepted ADR reference.
* **`B-05` — Blanket `path = "../"` ban breaks valid intra-repo manifests:** Rejecting literal `path = "../"` breaks `fuzz/Cargo.toml:14-18`, `crates/srx-site/Cargo.toml:16-18`, `crates/srx-ui/Cargo.toml:44`, `prangri/crates/pn-site/Cargo.toml:15-19`, and `mandrh/crates/mn-site/Cargo.toml:16-18`. *Fix:* Resolve each dependency `path` canonically (across `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[workspace.dependencies]`, `[patch.*]`, and `[target.'cfg(...)'.dependencies]`) and reject only paths that escape `repo_root` or cross a submodule boundary.
* **`B-06` — Circular Stage 0 rollout and CI configuration bugs:** Stage 0 adds `/.srx/ratchet.yaml` to `REQUIRED_LOCKS` and enables blocking `ratchet` in `reusable-provenance.yml` before Stage 1 creates `.srx/ratchet.*` and `ratchet.rs`. `.github/workflows/ci.yml:541` sets `continue-on-error: true` at the **job** level on `track-b-sn`; `ci.yml:922-925` passes `run_cargo_deny: false`; `supply-chain` does not check out submodules; and `--all-features` on `crates/srx-ui/Cargo.toml` violates the `K-INV-15` `gpui-native`/`gpui-headless` split (`ci.yml:471-485`). *Fix:* Split Stage 0 into `0a` (repo-local hygiene/drift), `0b` (`mandrh` `.gitmodules` per `design/labs.md` `OQ-L2`), and `0c` (separate blocking `cargo-deny` job with `run_cargo_deny` fixed and submodule/manifest loops). Move `REQUIRED_LOCKS` and blocking `ratchet` into Stage 1.
* **`B-07` — `ExitClass::Custody` category error and `ADR-0010` `-fno-lto` impossibility:** Grouping `ring`/`libcrux`/`rustls` with `libc`, `windows-sys`, and `/dev/kvm` applies hybrid PQC combiners and Wycheproof/ACVP checks to OS syscall ABIs. Cargo cannot disable LTO per dependency inside `[profile.dist]`; `-fno-lto` applies only to the excluded `srx-pqc-sys` archive ([ADR-0010](../adr/0010-pqc.md)). *Fix:* Limit `ExitClass::Custody` to audited crypto/TLS kernels (referencing `ADR-0010`'s archive rule) and state permanent OS/kernel ABI boundaries (`libc`, `windows-sys`, `/dev/kvm`) separately.
* **`B-08` — Missing `Risks & Limits` section and Alternatives Rule violation:** Feature spec omits a dedicated `Risks & Limits` section (`feature-spec-standard.md`). All 13 alternatives (A–M) attribute `"Rejected by author:"` without linked issues, discussions, or PRs. *Fix:* Add a concise `Risks & Limits` table linking [sovereignty.md](./sovereignty.md) and [business.md](./business.md) (do not duplicate all 6 strategic frameworks). Collapse redundant alternatives into 4–5 decision axes with pure technical/scope rationales (no unlinked personal attributions).
* **`B-09` — Incomplete `.srx/ratchet.*` schema, bootstrap deadlock, and `5-repo` vs. `6-repo` contradiction:** §1 mandates `ExitClass` tags in `.srx/ratchet.*`, yet the schema omits any `exit_classes` block (default unspecified). `allow_increases` omits `review_after`. `profiles` aggregation across multiple manifests is undefined. Stage 1 fails closed on missing `<base-ref>:.srx/ratchet.*` during its own bootstrap PR. Stage 0 adds `mandrh` to `ALLOWED_SUBMODULES` (`6`-repo) while editing `adr/README.md` to `5-repo` without amending `ADR-0019`. *Fix:* Define complete TOML schema (default `RoiRewrite`, explicit overrides only), add `--bootstrap` mode for initial creation, specify deduplicated-union vs. per-manifest aggregation, and record the `ADR-0019` `5 -> 6` submodule change in the Stage 1 ADR.
* **`B-10` — Style, precision, and factual Blockers (`egm-style`):** Line `48` (`G-5`) applies `"Clear"` to additions (`plain-ASCII authors`, `mn-*` bans). Lines `16`/`46`/`314` use unprovable `"Goodhart-proof"`, premature `"immediately"`, and unmeasured `< 2 s` as existing facts (`CALIBRATE`). Lines `18`/`36` misstate `"clears ... ISC attribution"` and claim `prangri/NOTICE` holds paths. Line `181` comment sums to `19`, not `23`. Line `372` omits the `pn-web` replacement target. Line `388` uses cryptic noun fragments (`existing`). Line `410` is a 57-word sentence with `-ing` forms and 5-word noun clusters. Line `414` mislabels `rayon` as an image codec. *Fix:* Rewrite all listed lines to crisp ASD-STE100 imperatives and calibrated facts.

### Majors (`M-01` through `M-10`)

* **`M-01` — Factual repository mismatches:** `prangri/NOTICE:8` and `prangri/REUSE.toml:23-27` already flag `Lucide` `ISC` paths; `crates/srx-editor/src/{diff,tokens}.rs:1-2` already carry `RSCode` headers; `mandrh/README.md:66` links `https://sharbh.dev/docs/adr/0033-mandrh/`; `monokai.toml` declares `spdx = "MIT"` and classic Monokai origin (`NOTICE:73-74` also needs update); `prangri/crates/pn-xtask/Cargo.toml:7` has `☠` and `pn-site/Cargo.toml:11` omits `Jatasra`; `prangri/deny.toml` is a deliberately minimal wall (check actual deps before adding `ring`/`Unicode-3.0`/`CDLA-Permissive-2.0`); reconcile `46+` vs. `65` tables and `824` vs. `460` dossiers.
* **`M-02` — Missing `validate.rs` test fix, `srx-docgen` `SKIP_DIRS`, and `mandrh` `nx` tuple:** Adding 4 locks to `REQUIRED_LOCKS` breaks hardcoded 11-entry fixture `sovereignty_guards_enforce_apache2_retired_key_and_codeowners` (`validate.rs:3254`). `crates/srx-docgen/src/check.rs` also needs `"mandrh"` in `SKIP_DIRS`. `mandrh` is not in `Trinity`, so keep `check_trinity_nx_parity` scope clear (or record exact tuple `("mandrh/Cargo.toml", "mandrh/crates/mn-site/assets/nx.css", "mandrh/crates/mn-site/src/nx.rs")`).
* **`M-03` — Unspecified `sn-site` `pn-web` replacement and `pn-site` SVG mapping:** Replacing `pn-web` in `shulni/crates/sn-site/Cargo.toml:20` with a `SharbhDev/prangri` git URL still fails `allow-git = []`, and a parent `path` breaks standalone `sn-site` builds. Specify the exact replacement and exact `prangri/crates/pn-site/` file paths + `srx-icons` export mapping.
* **`M-04` — Unspecified cross-repo execution model for `ratchet.rs`:** `Shulni`, `Prangri`, and `Mandrh` lack `crates/srx-xtask`. Specify how `SharbhDev/.github` `reusable-provenance.yml` obtains and SHA-pins `ratchet.rs` across sibling repos.
* **`M-05` — `Engine` rollback flag vs. `--all-features` and `allow_increases` ADR gate:** Keeping an outgoing CVE-affected `Engine` crate behind an opt-in feature collides with `--all-features` ceilings and `cargo-deny`. Defer any `transition_rollback` profile until the first `Engine` swap ADR opens. Specify `Status: Accepted` check on `adr_path`, `<= 72 h` waiver expiry, and `trait_wrapper` exception for utility-exempt crates (`serde`, `thiserror`, `bitflags`, `proptest`).
* **`M-06` — Dual-truth `deny_expiries`:** Duplicating `deny.toml` ignores inside `.srx/ratchet.toml` drifts on edits. Parse `[advisories].ignore` and `[bans].deny` wrappers straight from `deny.toml`, storing only optional `sunset_version` keyed by ID in `.srx/ratchet.toml`.
* **`M-07` — `P-01` carve-out precision, line budget, and Artifact Class 3 redefinition:** Narrow the carve-out so `P-01` still vetoes SPDX/license/`unsafe` breaches (only rewrite timing defers to `P-06`/`P-12`). `principles/cleanroom.md` is already `72` lines (only `8` left under `<= 80`). Do not silently drop external binaries from Class 3 (`principles/cleanroom.md:21`).
* **`M-08` — Self-containment and CLI spec gaps (`egm-comprehension`):** Define `Zone 1`/`Zone 2`, `Track A`/`B`, `Bucket D`, `StranglerSeam`, `Substrate-K`/`MN-3`, `Vyuha`, `Tantrh`, `Wycheproof`, `P-07`, `M-01`, and `ADR-0009`/`0010`/`0019` summaries. Drop the unnormalized `S` formula for a 3-item qualitative priority order. Specify `ratchet` subcommands (`report`, `diff`, `--json`, `--base` default), `main.rs` import and match arm, and `validate::run` offline behavior.
* **`M-09` — ADR slot collision, `DEFERRED.md` rows, and `.srx/ste-glossary.toml`:** `OQ-R2` omits `adr/0032-apps.md` (`design/README.md:36`) and `mandrh/README.md:66` claims `adr/0033-mandrh.md` — next free slot is likely `ADR-0034+`. Replace placeholder `adr/003x-rewrite.md`, define exact `DEFERRED.md` rows (only for unimplemented normative items), and declare new Technical Names in `.srx/ste-glossary.toml`.
* **`M-10` — ASD-STE100 Major style violations:** Shorten sentences over `25` descriptive / `20` procedural words, remove `-ing` verbs outside Technical Names, replace passive voice and the `laundering` metaphor (`misattribution`), remove subjective filler (`concise`, `honest`, `bloat`, `legacy`, `wastes`, `unacceptable`, `rot silently`), clarify `versionless` header semantics, and keep `cargo deny --all-features check` syntax uniform.

### Nits (`N-01` through `N-08`)

* **`N-01`:** Fix `Cargo.toml:175-177` -> `174-176`; note `.github/CODEOWNERS:10-11` already locks `/Cargo.toml` and `/deny.toml`.
* **`N-02`:** Reconcile `exclude` counts (`23` today -> `24` with `mandrh`; `catalog` not in `exclude`; `srx-pqc-sys` and `srx-site` double-counted).
* **`N-03`:** Remove hardcoded `/Users/sarvex/Knowledge/sharbh`; move closed `OQ-R1` out of `Open Questions`; fix `10+` vs. `11` `SharbhDev` repos; pick one term between `Trinity` and `Trika`.
* **`N-04`:** Cite exact stale lines in `adr/README.md` (`6`, `13`, `34`, `75`, `109`, `145`, `ADR-0029`, `ADR-0030`) and `design/sovereignty.md:107,260,375`.
* **`N-05`:** Keep `validate.rs` (`3,265` lines) lean via a single `ratchet::check` call; note `unwrap_used`/`expect_used` lints for `ratchet.rs`; use `--offline --locked` (not `--locked`); add a `Research Evidence Base` table; wrap synced counts in `<!-- srx:sync -->`.
* **`N-06`:** Add a Stage 0 verification checkpoint, `srx-lint`, `cargo xtask research audit-citations`, `srx-font` `clippy`, macOS `gpui_platform_apple`/`srx-ui` tests, explicit `--config deny.toml --manifest-path` loop, and missing negative tests.
* **`N-07`:** Remove weeds (`migration_backup_path_for`, `8 MiB`/`120 s`) from high-level sections; fix Mermaid `CI -->` direction; clarify `srx-track` advisory source; tighten `DisposableShim` trigger wording; note `srx-flagship`/`srx-island` `☠` in `authors`.
* **`N-08`:** Clean remaining STE-100 Nits (`Switch`/`Change`, `Lock`/`Assign owner`, `Scope:` noun clusters, possessive `'s`, `lines` vs. `LOC`, `Linting:` -> `Lint check:`, `flow agents render` targets).

---

## Traceability Matrix

| Consolidated ID | Source Stage / Reviewer Findings |
| :--- | :--- |
| `B-01` | S5 `zoom-out` #1, S5 `inventive` #1, S7 `design` #4, S8 `zoom-out` #3, S9 `readiness` #1, S9 `codebase` #1 |
| `B-02` | S5 `zoom-out` #4, S5 `inventive` #3, S6 `comprehension` #1/#6/#10, S7 `design` #1/#3, S7 `structural` #9, S8 `zoom-out` #1, S9 `readiness` #2/#3/#7, S9 `codebase` #3 |
| `B-03` | S5 `zoom-out` #2/#3, S5 `inventive` #5/#7, S6 `comprehension` #3/#6/#15, S7 `design` #5, S8 `zoom-out` #2, S9 `readiness` #2/#5, S9 `codebase` M#3 |
| `B-04` | S5 `zoom-out` #7, S5 `inventive` #6, S6 `comprehension` #2/#13, S7 `design` #2, S8 `zoom-out` #4, S9 `readiness` #2 |
| `B-05` | S6 `comprehension` #4, S7 `design` #5, S8 `zoom-out` #5, S9 `codebase` #2 |
| `B-06` | S5 `zoom-out` #8, S5 `inventive` #2, S7 `design` #10, S7 `structural` #12, S8 `zoom-out` #5, S9 `readiness` #6, S9 `codebase` M#4 |
| `B-07` | S5 `zoom-out` #5, S6 `comprehension` #14, S7 `design` #6, S7 `structural` #6, S8 `zoom-out` #6 |
| `B-08` | S7 `design` #7/#12, S7 `structural` #1/#2, S8 `zoom-out` #7 |
| `B-09` | S6 `comprehension` #5/#9/#11, S7 `structural` #3/#4/#9, S8 `zoom-out` #7/#9, S9 `readiness` #4 |
| `B-10` | S7 `style` #1–#5, S9 `style` #1–#4 |
| `M-01` | S7 `design` #8, S8 `zoom-out` #9, S9 `codebase` M#5 |
| `M-02` | S5 `zoom-out` #8, S8 `zoom-out` #5, S9 `readiness` M#8, S9 `codebase` M#1/#8 |
| `M-03` | S6 `comprehension` #7, S9 `readiness` M#11, S9 `codebase` M#2 |
| `M-04` | S7 `design` #9, S7 `structural` #10 |
| `M-05` | S5 `inventive` #4/#5, S7 `design` #11, S8 `zoom-out` #7/#8 |
| `M-06` | S5 `zoom-out` #6, S7 `design` N#18, S8 `zoom-out` #8 |
| `M-07` | S5 `zoom-out` #10, S7 `design` #13, S7 `structural` #6/#7/#8, S8 `zoom-out` #8 |
| `M-08` | S5 `zoom-out` #9, S6 `comprehension` #12/#14–#19, S7 `structural` #11, S9 `readiness` M#9, S9 `codebase` M#6 |
| `M-09` | S5 `inventive` N#8, S6 `comprehension` #8, S7 `structural` #5, S9 `readiness` M#10 |
| `M-10` | S7 `style` #6–#32, S9 `style` #5–#17 |
| `N-01`–`N-08` | S5 `zoom-out` #11–#14, S5 `inventive` N#8, S6 `comprehension` #20–#27, S7 `design` N#14–#22, S7 `structural` N#13–#20, S7 `style` #33–#53, S8 `zoom-out` #9, S9 `readiness` N#14–#17, S9 `codebase` N#1–#10, S9 `style` #18–#29 |

---

## Resolution Triage

* **Summary:** `27` `PROPOSE FIX`, `1` `ESCALATE` (`M-03`), `0` `CONTEST`.

| ID | Triage | Planned Edit in `design/rewrite.md` |
| :--- | :--- | :--- |
| `B-01` | `PROPOSE FIX` | Freeze `vendor/zed-font-kit` under `ExitClass::DisposableShim`; drop `sysfonts.rs` and `vendor/zed-font-kit/` deletion; correct `14` codecs plus `rayon` and gate `image` trim on caller check. |
| `B-02` | `PROPOSE FIX` | Adopt `.srx/ratchet.toml` (explicit ADR exception, minimal TOML reader); reuse `package::run_cmd_bounded` (`16 MiB`), `dispatch::read_regular_utf8_capped`, and `release::parse_semver`; drop `transitive_unsafe_crates` and `Cargo.lock` v4 parser; define lockfile-less handling, `--filter-platform`, and `resolve.nodes` edge separation. |
| `B-03` | `PROPOSE FIX` | Split `[static_graph]` (offline, `VERSION >= sunset_version`) from `[dynamic_artifact]` (release/nightly CI); keep `deny.toml` valid v0.18+; run `review_after` on scheduled CI / tip of `main` with `--as-of YYYY-MM-DD`. |
| `B-04` | `PROPOSE FIX` | Switch `REUSE.toml` `crates/**` from `override` to `closest` (or non-overlapping globs); replace custom receipt and full-repo scan with base-ref `zone2_code_paths` removal check requiring an accepted ADR path. |
| `B-05` | `PROPOSE FIX` | Replace literal `path = "../"` ban with canonical `repo_root` containment across all Cargo dependency tables. |
| `B-06` | `PROPOSE FIX` | Split Stage 0 into `0a` (hygiene), `0b` (`mandrh` per `OQ-L2`), and `0c` (separate blocking `cargo-deny` job, `run_cargo_deny` fixed, `K-INV-15` split); move `REQUIRED_LOCKS` and blocking `ratchet` to Stage 1. |
| `B-07` | `PROPOSE FIX` | Restrict `ExitClass::Custody` to audited crypto/TLS (`-fno-lto` scoped to `srx-pqc-sys` per `ADR-0010`); move `libc`, `windows-sys`, and `/dev/kvm` to `ExitClass::OsAbi`. |
| `B-08` | `PROPOSE FIX` | Add concise `## Risks and Limits` linking `sovereignty.md`/`business.md`; collapse Alternatives A–M into `5` decision axes with pure technical rationales (no unlinked personal attributions). |
| `B-09` | `PROPOSE FIX` | Complete `.srx/ratchet.toml` schema (`[exit_class_overrides]`, `[[deny_sunsets]]`, `[[allow_increases]]`, deduplicated-union `profiles`, `--bootstrap`); record `ADR-0019` `5 -> 6` submodule update in `adr/NNNN-rewrite.md` (`ADR-0052+`). |
| `B-10` | `PROPOSE FIX` | Fix all `egm-style` Blockers (`G-5`, calibrated `"Goodhart-proof"` / `"immediately"` / `< 2 s`, `ISC` phrasing, `23` excludes comment, `rayon`, sentence lengths, fragments). |
| `M-01` | `PROPOSE FIX` | Reconcile factual mismatches (`Lucide` already flagged, `rscode` headers present, `mandrh` HTTPS link, `20` Class 3 `MIT` palettes, `pn-xtask`/`pn-site` `authors`, minimal `prangri/deny.toml`, `65` tables). |
| `M-02` | `PROPOSE FIX` | Add `validate.rs` `CODEOWNERS` test fix, `tools/srx-docgen/src/check.rs` `SKIP_DIRS` `"mandrh"`, and `check_vyuha_nx_parity` exact tuple `("mandrh/Cargo.toml", "mandrh/crates/mn-site/assets/nx.css", "mandrh/crates/mn-site/src/nx.rs")`. |
| `M-03` | **`ESCALATE` → Resolved** | Resolved via Option (a): replace `pn-web` in `shulni/crates/sn-site/Cargo.toml:20` with a small first-party `sn-site` module (`allow-git = []`). Specify exact `prangri/crates/pn-site/src/` SVG files. |
| `M-04` | `PROPOSE FIX` | Specify `Tantrh/.github` `reusable-provenance.yml` runs `srx-xtask` `ratchet check` from a SHA-pinned checkout of `Tantrh/sharbh`. |
| `M-05` | `PROPOSE FIX` | Defer `transition_rollback` profile until first `Engine` swap ADR opens; specify `Status: Accepted` check, `<= 72 h` waiver expiry, and `trait_wrapper = "exempt:utility"`. |
| `M-06` | `PROPOSE FIX` | Parse `[advisories].ignore` and `[bans].deny` wrappers straight from `deny.toml`; store only optional `sunset_version` keyed by ID in `.srx/ratchet.toml`. |
| `M-07` | `PROPOSE FIX` | Narrow `P-01` carve-out (SPDX/license/`unsafe` still veto; only rewrite timing defers to `P-06`/`P-12`); keep edit to 2–3 lines; retain external binaries in Class 3. |
| `M-08` | `PROPOSE FIX` | Add compact `### Cold-Reader Glossary`; replace `S` formula with 3-item qualitative priority; specify `ratchet` CLI subcommands, `main.rs` dispatch arm, and offline `validate::run`. |
| `M-09` | `PROPOSE FIX` | Assign `adr/NNNN-rewrite.md` (`ADR-0052+` after `origin/main` `ADR-0001`–`ADR-0051`), keep `DEFERRED.md` rows strictly for unimplemented normative items, and add `.srx/ste-glossary.toml` to Stage 1. |
| `M-10` | `PROPOSE FIX` | Rewrite all Major ASD-STE100 issues (sentence lengths, `-ing`, passive voice, `misattribution`, filler words, `versionless` header clarification, uniform `cargo deny --all-features check`). |
| `N-01`–`N-08` | `PROPOSE FIX` | Fix line ranges (`Cargo.toml:174-176`), `CODEOWNERS:10-11` note, `exclude` counts (`25` on `origin/main`), `11` org repos, `Trika`, `adr/README.md`/`sovereignty.md` line refs, `--offline --locked`, `Research Evidence Base`, Stage 0/1 Verification Plan checkpoints, altitude weeds, Mermaid arrow, and minor STE-100 edits. |

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Report |
| :--- | :--- | :--- | :--- |
| [`10.1145/361598.361623`](https://doi.org/10.1145/361598.361623) | `adopt` | [orchestration](../research/orchestration.md) | Parnas information hiding backs trait-wrapped `Foundation` seams (`M-05`, `M-07`). |
| [`10.1145/344949.344959`](https://doi.org/10.1145/344949.344959) | `counterpoint` | [editor](../research/editor.md) | High toolkit upkeep cost grounds freezing `vendor/zed-font-kit` and `vendor/gpui_platform_apple` (`B-01`). |
| [`2612.15912v1`](https://arxiv.org/abs/2612.15912v1) | `counterpoint` | [verification](../research/verification.md) | Unsafe Rust soundness gaps ground isolating `libc`/`windows-sys`/`/dev/kvm` under `ExitClass::OsAbi` (`B-07`). |
