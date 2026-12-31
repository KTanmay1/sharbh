# Sharbh Checkpoint 0C Self-Host Bootstrap Security

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Implemented (Waves 1–2B: `4f79df316`, `7be4016bd`, plus Wave 2B hardening)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2026-12-31`
* **References:** [Design Index](./README.md) | [RFC-H1 Attention](./attention.md) | [Review](./review.md) | [Roadmap](./roadmap.md) | [Testing Architecture](./testing.md) | [Updater Rollback](./updater.md) | [Assurance](./assurance.md) | [Workflows](./workflows.md) | [ADR-0009: Two-Track](../adr/0009-shulini.md) | [ADR-0020: Commercial](../adr/0020-commercial.md) | [ADR-0028: Testing](../adr/0028-testing.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [ADR-0040: Convergence](../adr/0040-convergence.md) | [ADR-0041: Schema](../adr/0041-schema.md) | [ADR-0042: Bootstrap](../adr/0042-bootstrap.md) | [ADR-0045: Attention](../adr/0045-attention.md) | [Core Principles](../principles/README.md) | [Verify Spec](../specs/verify.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `N-1 Verifier Bundle` | Immutable binaries from the previous trusted generation stored outside all worktrees under `$SRX_BOOTSTRAP_HOME/n-minus-1/`. |
| `Generation Counter` | Monotonic `u64` integer in `bootstrap-state.toml` and `BootstrapManifestPredicate` that blocks downgrade replay. |
| `Bootstrap Trust Root` | Existing `srx_verify::TrustRoot` Ed25519 key set and `revoked_key_ids` list that verifies `DSSE` envelopes. |
| `DSSE v1.0 PAE` | Dead Simple Signing Envelope version 1.0 Pre-Authentication Encoding in `crates/srx-verify/src/dsse.rs`. |
| `Bootstrap Protected Path` | Closed path superset in `crates/srx-policy/src/paths.rs::is_bootstrap_protected_path` that requires `N-1` authority and human review. |
| `Dual-Generation Check` | Rule where `N-1` always judges a candidate diff; candidate `N` runs only as a non-authoritative smoke test after `N-1` passes. |
| `WalkthroughRequired` | Review tier from [review.md](./review.md) that blocks auto-clear and mandates human inspection before promotion. |
| `Refinery Staging Ref` | Remote branch `refs/heads/refinery/verified` where verified unsigned batches wait for human SSH-signed promotion. |
| `AirgapLocal` | Default network posture that denies outbound egress during candidate builds and verification. |
| `Track A / Track B` | `Track A` is the frozen `44`-crate Sharbh workspace; `Track B` holds separate submodules `./prangri`, `./shulni`, and `./mandrh`. |

## Overview

This specification defines **Checkpoint `0C` Self-Host Bootstrap Security** for Sharbh. It splits out the self-host security boundary from `RFC-H1` ([attention.md](./attention.md)). The companion record is [ADR-0042](../adr/0042-bootstrap.md) (`Status: Accepted`).

In [roadmap.md](./roadmap.md), Checkpoint `0C` covers the `18`-crate pre-ADE self-host milestone (`srx-tui`, `srx-llm`, `srx-agent`, `srx-vcs`, `srx-lint`). This RFC defines the trust gate required before any Sharbh agent verifies or promotes edits to `Tantrh/sharbh`.

The design preserves every workspace invariant:

* `0` new Track A crates (`44` unchanged across `L0` to `L4`, zero upward Cargo edges).
* `0` new dependencies in `tools/srx-flow` or `tools/srx-xtask` (`std`-only tools).
* `0` new `srx-kernel.db` tables (`KERNEL_V21_DDL`, `94` tables unchanged).
* `0` schema changes to `srx-audit.db` (`user_version = 1`, `7` tables, `14` triggers).
* `0` primary `CapFlags` bits (`52/64` used) and `0` `rpc_kind` opcodes (`0x0DF6..=0x0DFF` free).
* `0` Track B coupling to `./shulni`, `./prangri`, or `./mandrh` ([ADR-0009](../adr/0009-shulini.md)).

## The Problem

Five gaps exist on `origin/main` across self-host verification and promotion:

1. **Candidate-built verifier in `srx-flow step`:** `tools/srx-flow/src/queue.rs::eval_subset` executes `cargo xtask docs sync`, `cargo xtask docs check`, and `--verify-cmd` inside `stage` (`current_dir(stage)`). A candidate edit to `tools/srx-xtask/` or `Cargo.toml` can alter its own verifier. That violates Principle `P-04`.
2. **Unverified CI `merge_base` checkout:** `.github/workflows/ci.yml` (`tdd-replay`) builds `$RUNNER_TEMP/srx-gate/{srx-xtask,srx-verify}` from `MERGE_BASE`. It does not check `MERGE_BASE` commit signatures against `.srx/allowed_signers`. It does not check binary SHA-256 digests. It omits `srx-flow`.
3. **Split protected-path definitions:** `tools/srx-xtask/src/tdd.rs::is_trust_sensitive_path` checks only `.cargo/config.toml`, `build.rs`, `tools/srx-xtask/`, `crates/srx-xtask/`, and `crates/srx-verify/`. It misses `srx-policy`, `srx-sandbox`, `srx-store`, `srx-kernel`, `srx-proto`, `srx-sys`, `srx-vcs`, `srxd`, `srx-oracle`, `srx-web`, `srx-flow`, `srx-docgen`, `srx`, `srx-agent`, `srx-llm`, `srx-wasm`, `srx-proxy`, `.githooks/`, `.github/workflows/`, `.srx/`, and `Cargo.lock`.
4. **Unsigned local `Refinery-Attestation` trailer:** `tools/srx-flow/src/queue.rs::promote_execute` writes `Refinery-Attestation: sha256:<manifest_sha256>`. It omits an `ed25519_dalek` `DSSE` v1.0 `in-toto` bundle that binds the `N-1` verifier digest, `tree_oid`, `base_oid`, protected paths, and receipt digests.
5. **Uncontained candidate `build.rs` and environment:** Candidate `cargo check` and `cargo test` runs execute arbitrary `build.rs` scripts and procedural macros. Inherited `RUSTC_WRAPPER`, `RUSTFLAGS`, `CARGO_TARGET_*_RUNNER`, `LD_PRELOAD`, `DYLD_*`, or `~/.ssh` paths permit credential theft or judge hijacks.

## Goals

* **G-1 (External immutable `N-1` bundle):** Store pinned `N-1` verifier binaries (`0555`) inside a `0700` directory outside all repos and worktrees.
* **G-2 (Ed25519-only `DSSE` provenance):** Reuse `crates/srx-verify/src/dsse.rs` to sign and verify `BootstrapManifestPredicate` and `BootstrapEvalPredicate`.
* **G-3 (Unified protected-path surface):** Define `is_bootstrap_protected_path` as one superset over `is_review_protected_path` and `is_trust_sensitive_path`. Force `N-1` authority and `WalkthroughRequired`.
* **G-4 (Scrubbed and jailed candidate execution):** Clear inherited environment variables, run static checks before `cargo`, and confine candidate builds under `srx-jail` and `AirgapLocal`.
* **G-5 (Anti-rollback, fallback, and `< 5 s` freeze):** Track monotonic generation state outside worktrees, keep an `n-minus-2` fallback slot, and enforce `$SRX_BOOTSTRAP_HOME/FREEZE` within `< 5 s`.
* **G-6 (CI `tdd-replay` parity):** Verify `MERGE_BASE` SSH signatures against `.srx/allowed_signers` in CI and build `srx-flow` beside `srx-xtask` and `srx-verify`.

## Non-Goals

* **NG-1:** Do not grant autonomous agents signing-key custody or self-promotion rights to `origin/main`.
* **NG-2:** Do not embed `SSHSIG` inside `DSSE` envelopes. Git commits keep human SSH signing (`commit.gpgsign=true`).
* **NG-3:** Do not couple this RFC to Track B `Shulni` Stage-2 C11 fixed-point bootstrap (`tools/srx-xtask/src/sn.rs::run_bootstrap_stage2`).
* **NG-4:** Do not add new Track A crates, SQLite tables, `CapFlags` bits, or `rpc_kind` opcodes.
* **NG-5:** Do not add external Cargo dependencies to `tools/srx-flow` or `tools/srx-xtask`.
* **NG-6:** Do not mandate Diverse Double-Compiling (`rustc` versus `mrustc`) in Checkpoint `0C`. No production alternate Rust `1.92+` Edition `2024` compiler exists today.
* **NG-7:** Do not replace `srx update` rollback (`design/updater.md`). This RFC covers self-host development verifiers only.

## Open Questions

None. Checkpoint `0C` defers Diverse Double-Compiling to a future reproducible-build RFC when an alternate Rust `Edition 2024` compiler matures.

## Critical User Journeys (CUJs)

### CUJ 1: Routine Self-Host Change Outside Protected Paths

* **Given:** `$SRX_BOOTSTRAP_HOME/n-minus-1/` holds verified generation `G` binaries and a valid `bootstrap-manifest.dsse.json`.
* **When:** An agent submits a candidate change outside `is_bootstrap_protected_path` and runs `SRX_SELF_HOST=1 srx-flow step`.
* **Then:** `srx-flow` checks `FREEZE`, verifies `bootstrap-manifest.dsse.json` and binary SHA-256 digests with `O_NOFOLLOW`, and runs `N-1` static gates. It then runs candidate tests with a scrubbed environment under `AirgapLocal`. It emits a signed `BootstrapEvalReceipt` (`DSSE`) and stores a `< 4 KiB` pointer in `srx-audit.db` under `"srx_bootstrap_v1"`. A human signs and promotes the commit via `srx-flow promote-execute`.

### CUJ 2: Candidate Change Inside `is_bootstrap_protected_path`

* **Given:** A candidate diff edits `crates/srx-verify/src/gates.rs` or `tools/srx-flow/src/queue.rs`.
* **When:** `srx-flow step` evaluates the queued commit.
* **Then:** `srx-flow` refuses candidate `cargo xtask` and any repo-supplied `--verify-cmd`. It runs `N-1` `srx-verify` and `srx-xtask` exclusively. It emits `[T1:TRUST]`, sets `walkthrough_required = true`, and blocks auto-clear (`RFC-A` and `RFC-H1`). Any optional `N` self-smoke runs only after `N-1` passes and stays non-authoritative.

### CUJ 3: Human Generation Promotion (`G -> G+1`) and `n-minus-2` Recovery

* **Given:** `CiTier 1` passes on `refs/heads/refinery/verified` and a human verifies the candidate artifacts.
* **When:** The human signs a new `bootstrap-manifest.dsse.json` (`generation = G+1`) with the offline Ed25519 `TrustRoot` key and runs `srx-flow bootstrap promote-slot`.
* **Then:** `srx-flow` validates the new `DSSE` bundle against `min_generation = G`, moves `n-minus-1/` to `n-minus-2/`, installs `G+1` at `0555`, and advances `bootstrap-state.toml`. If `G+1` shows a defect later, the human adds the key to `TrustRoot::revoked_key_ids` and runs `srx-flow bootstrap recover-n2 --reason <text>`. That command writes an `OperatorOverride` audit receipt.

### CUJ 4: Emergency Self-Host Freeze

* **Given:** An operator detects a compromised verifier generation or anomalous agent batch.
* **When:** The operator creates `$SRX_BOOTSTRAP_HOME/FREEZE` (`0600`) or advances `org_policy_state` for `org_scope = 'bootstrap:selfhost'`.
* **Then:** Active `srx-flow step` and `srx-flow promote-execute` checks abort before execution or push within `< 5 s`. The operator lifts the freeze only after manual review and `OperatorOverride` audit entry.

## Technical Plan (Architecture)

```mermaid
flowchart TD
    Cand["Candidate Worktree (Untrusted Data)"] --> Flow["srx-flow Launcher (std-only)"]
    Freeze["FREEZE File or org_policy_state Epoch"] --> Flow
    Home["$SRX_BOOTSTRAP_HOME (0700, outside repo)"] --> N1["n-minus-1 Binaries (0555) + DSSE Manifest"]
    N1 --> Check["O_NOFOLLOW + (dev, ino) + SHA-256 + Ed25519 DSSE Verify"]
    Flow --> Check
    Check --> Static["Pre-Build Static Gates (N-1 assert-delta, assert-balance, scan-allow, paths)"]
    Static --> Jail["Sandboxed Candidate Test Run (Scrubbed Env + AirgapLocal + srx-jail)"]
    Jail --> Receipt["BootstrapEvalReceipt (DSSE) + srx-audit.db ext_jcs srx_bootstrap_v1"]
    Receipt --> Human["Human WalkthroughRequired + SSH-Signed git commit-tree -S"]
    Human --> Main["origin/main"]
```

### 1. Immutable External `N-1` Verifier Bundle and Monotonic State

Store all self-host verifier artifacts outside every Git checkout and worktree root.

* **Location:** `$SRX_BOOTSTRAP_HOME` (default `~/.local/share/sharbh/bootstrap/`). Reject any path inside the repository root, `.git`, or `~/Knowledge/worktrees/`.
* **Permissions:** Directory mode `0700` owned by current UID. Files inside `n-minus-1/` and `n-minus-2/` use mode `0555`. State files use mode `0600`. These modes block accidental edits; same-UID host compromise stays out of scope until Checkpoint `0C-B` (separate UID, `fexecve`, `chattr +i`, or `chflags schg`).
* **Layout:**
  * `$SRX_BOOTSTRAP_HOME/n-minus-1/{srx-xtask,srx-verify,srx-flow}`
  * `$SRX_BOOTSTRAP_HOME/n-minus-1/bootstrap-manifest.dsse.json`
  * `$SRX_BOOTSTRAP_HOME/n-minus-2/{srx-xtask,srx-verify,srx-flow,bootstrap-manifest.dsse.json}`
  * `$SRX_BOOTSTRAP_HOME/bootstrap-state.toml`
  * `$SRX_BOOTSTRAP_HOME/FREEZE` (optional kill-switch file)
* **`bootstrap-state.toml` fields (strict `std`-only parser in `tools/srx-flow/src/bootstrap.rs`, `<= 16 KiB`):**
  * `schema_version: u32` (`1`)
  * `min_generation: u64` (monotonic floor)
  * `active_manifest_sha256: String` (`64` lowercase hex chars)
  * `srx_xtask_sha256: String` (`64` lowercase hex chars; pinned before `exec`)
  * `srx_verify_sha256: String` (`64` lowercase hex chars; breaks circular `srx-verify` self-check)
  * `srx_flow_sha256: String` (`64` lowercase hex chars; pinned before `exec`)
  * `trust_root_version: u64` (monotonic anti-rollback anchor)
  * `last_verified_utc_secs: i64`
  * `frozen: bool`
* **Pre-exec verification:** Open the manifest and every binary with `O_NOFOLLOW` and `O_NONBLOCK` on Unix. Confirm `fmeta.dev() == meta.dev()` and `fmeta.ino() == meta.ino()`. Confirm regular file, owner UID match, and zero group or world write bits. Verify each binary against its pinned SHA-256 digest in `bootstrap-state.toml` in constant time before `exec` (`n-minus-1/srx-verify` never checks its own initial hash).
* **Crypto boundary:** `tools/srx-flow` remains zero-dependency. It computes SHA-256 with its pure-Rust helper (`queue.rs::sha256_bytes`) and invokes `n-minus-1/srx-verify bootstrap-manifest --verify` out-of-process to check `ed25519_dalek` `DSSE` signatures.

### 2. `ed25519_dalek` `DSSE` v1.0 Schemas (`crates/srx-verify/src/dsse.rs`)

Reuse current `OfflineProofBundle`, `InTotoStatement`, `DsseEnvelope`, `TrustRoot`, `verify_trust_root`, `NonceReplayStore`, `dsse_pae`, `MAX_DSSE_PAYLOAD_BYTES`, `MAX_BUNDLE_JSON_BYTES`, `LinearSecretMatcher`, and invisible/BiDi checks. Enforce `ed25519_dalek` signatures only. Reject `SSHSIG` inside `DSSE` envelopes.

* **`SHARBH_BOOTSTRAP_PREDICATE_V1`:** `"https://sharbh.dev/attestation/bootstrap/v1"`
  * `BootstrapBinaryDigest`: `{ name: String, sha256_hex: String, size_bytes: u64 }` (closed names: `srx-xtask`, `srx-verify`, `srx-flow`).
  * `BootstrapManifestPredicate`: `{ generation: u64, source_commit_oid: String, source_tree_oid: String, target_triple: String, rustc_version: String, built_utc: String, trust_root_version: u64, binaries: Vec<BootstrapBinaryDigest>, eval_nonce: String }`.
* **`SHARBH_BOOTSTRAP_EVAL_PREDICATE_V1`:** `"https://sharbh.dev/attestation/bootstrap-eval/v1"`
  * `BootstrapEvalPredicate`: `{ generation: u64, manifest_sha256_hex: String, base_oid: String, candidate_oid: String, candidate_tree_oid: String, protected_paths_hit: Vec<String>, walkthrough_required: bool, static_gates_passed: bool, sandbox_tests_passed: bool, ademark_receipt_sha256: Option<String>, cagebench_receipt_sha256: Option<String>, eval_utc: String, replay_nonce: String }`.
* **Quorum rule:** Solo bootstrap requires `quorum_m >= 1`. Release and multi-maintainer self-host trees require `quorum_m >= 2`. Reject any key listed in `TrustRoot::revoked_key_ids`.
* **Audit linkage:** Store the `< 4 KiB` RFC 8785 JCS pointer in `srx-audit.db::verify_receipts.ext_jcs` under namespaced key `"srx_bootstrap_v1"` (`format_verify_receipt_pointer_ext_jcs`). Do not modify `srx-audit.db` DDL.

### 3. Unified Protected-Path Surface (`is_bootstrap_protected_path`)

Define one authoritative path predicate in `crates/srx-policy/src/paths.rs::is_bootstrap_protected_path(rel_path: &str) -> bool`. It extends `is_review_protected_path(rel_path)` with:

* `tools/srx-xtask/`, `tools/srx-flow/`, `tools/srx-docgen/`, and `tools/srx-pqc-sys/`
* `crates/srx/`, `crates/srx-agent/`, `crates/srx-llm/`, `crates/srx-wasm/`, `crates/srx-sandbox-sys/`, and `crates/srx-proto-sys/`
* `Cargo.lock` (already covered by `is_review_protected_path`; `srx-proxy` lives inside `crates/srx-sandbox/src/bin/srx_proxy.rs`)

Because `tools/srx-xtask` and `tools/srx-flow` stay zero-dependency, `tools/srx-xtask/src/tdd.rs::is_trust_sensitive_path` and `tools/srx-flow/src/bootstrap.rs::is_bootstrap_protected_path` match this exact list and canonicalizer. Shared vectors live in `.srx/bootstrap-protected-paths.golden` and run in all three test suites.

When any changed file in `base_oid..candidate_oid` matches `is_bootstrap_protected_path`:

1. Emit `[T1:TRUST]` (`EXIT_TRUST_REVIEW = 4` unless `--allow-protected-with-n1` is passed).
2. Force `N-1` external evaluation and reject candidate `cargo xtask` and repo-supplied `--verify-cmd`.
3. Set `walkthrough_required = true` in `BootstrapEvalPredicate`.
4. Block `RFC-A` and `RFC-H1` auto-clear for the entire batch.

### 4. Hardened `srx-flow` Launcher, Environment Scrubbing, and CI Parity

Update `tools/srx-flow/src/queue.rs::eval_subset` and `promote_execute`:

1. **Freeze check:** Abort immediately if `$SRX_BOOTSTRAP_HOME/FREEZE` exists or if `bootstrap-state.toml` sets `frozen = true`. Also honor `org_policy_state` monotonic epochs when `srxd` runs (`org_scope = 'bootstrap:selfhost'`).
2. **Static-before-build order:** Run `N-1` `srx-verify` lexical checks (`assert-delta`, `assert-balance`, `scan-allow`) and `is_bootstrap_protected_path` before `cargo` executes candidate code.
3. **Environment scrubbing:** Call `cmd.env_clear()`. Pass only `PATH`, `HOME` (ephemeral empty `0700` sandbox directory under `N-1`), `CARGO_HOME`, `CARGO_INCREMENTAL=0`, `RUSTUP_HOME`, `CARGO_TARGET_DIR`, `TMPDIR`, `SRX_BOOTSTRAP_HOME`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` on Unix, and required Windows runtime keys (`SYSTEMROOT`, `COMSPEC`, `USERPROFILE`, `PATHEXT`, `TEMP`, `TMP`, `LOCALAPPDATA`). Block `RUSTC_WRAPPER`, `RUSTFLAGS`, `LD_PRELOAD`, `DYLD_*`, `SSH_AUTH_SOCK`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_EXEC_PATH`, `*_RUNNER`, `*_KEY`, `*_TOKEN`, and `*_SECRET`.
4. **Sandbox containment:** Run candidate checks with an ephemeral sandbox `HOME` on all three OSes. Strict `srx-jail` mount and network isolation runs on Linux; macOS Seatbelt and Windows Job Objects report `BestEffort` (`0C-B` tracks strict cross-OS sandboxing).
5. **Dual-generation rule:** Never let candidate-built binaries judge the candidate commit. After `N-1` passes, an optional non-authoritative `N` self-smoke can record telemetry only.
6. **Signed promotion trailer:** Extend `promote_manifest` and `promote_execute` to attach `Bootstrap-Receipt: blake3:<hex>` beside `Refinery-Attestation: sha256:<hex>`.
7. **CI `tdd-replay` parity (`.github/workflows/ci.yml`):** Extract `.srx/allowed_signers` from `$BASE_SHA` into `$RUNNER_TEMP/srx-gate/allowed_signers` (never from candidate PR `HEAD`). Run `git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$GATE_BIN/allowed_signers" verify-commit "$MERGE_BASE"` before checkout into `$RUNNER_TEMP/srx-gate-src`. Build `srx-xtask`, `srx-verify`, and `srx-flow` from `MERGE_BASE`. Hash all three binaries into `$GATE_BIN/SHA256SUMS`. Run `srx-xtask tdd verify-range` with `env -i` and `CARGO_INCREMENTAL=0`. Include `tools/srx-flow/**` in the `rust-cache` key.

### 5. Recovery, Freeze Switch, and Track B Isolation

* **`n-minus-2` recovery:** Keep one prior generation in `$SRX_BOOTSTRAP_HOME/n-minus-2/`. Recovery runs only via explicit human `srx-flow bootstrap recover-n2 --reason <text>`. It records the compromised key in `TrustRoot::revoked_key_ids`, appends an `OperatorOverride` audit entry, and does not silently lower `min_generation` without explicit operator confirmation.
* **Freeze check and `0C-B` status:** `FREEZE` check executes at start of `step`, inside `eval_subset`, in `promote-slot`, before `promote_execute` pushes, and inside running command loops. Checkpoint `0C-B` (`17ef46864`, `dc0354f1e`) implements `< 5 s` mid-build process-group cancellation, `srx-audit.db` `"srx_bootstrap_v1"` writer/outbox, `org_policy_state` `'bootstrap:selfhost'` scope/IPC, `quorum_m >= 2` multi-maintainer ceremonies, `SqliteNonceReplayStore`, strict cross-OS sandbox env, and `srx-policy::hub` consolidation. Same-UID immutability (`fexecve`, sealed `memfd`, `chattr +i`, `chflags schg`) stays deferred.
* **Track B isolation:** Keep `tools/srx-xtask/src/sn.rs::run_bootstrap_stage2` (`Shulni` ISO C11 fixed-point bootstrap) completely separate per [ADR-0009](../adr/0009-shulini.md).

## Alternatives Considered

### Alternative A: Verify Candidate Diffs with Candidate-Built `cargo xtask`

* **Pros:** Zero external state directory or generation rotation.
* **Cons:** A malicious or buggy diff to `tools/srx-xtask/`, `crates/srx-verify/`, or `build.rs` alters its own judge.
* **Reason for Rejection:** Violates `P-04` (deterministic verification). External `N-1` authority is mandatory.

### Alternative B: Keep Checkpoint `0C` Inside `RFC-H1` (`design/attention.md`)

* **Pros:** One combined document for self-improvement and attention metrics.
* **Cons:** Couples host-level bootstrap trust to `HAVO` `KERNEL_V21_DDL` (`94` tables, [ADR-0045](../adr/0045-attention.md)) and slows both reviews.
* **Reason for Rejection:** Rejected in `RFC-H1` Rounds 1–5. Separate RFC and ADR keep both boundaries small and auditable.

### Alternative C: Link `ed25519-dalek` Directly Inside `tools/srx-flow` and `tools/srx-xtask`

* **Pros:** In-process `DSSE` verification with no `srx-verify` subprocess.
* **Cons:** Breaks the zero-dependency `std`-only invariant of both `tools/srx-flow` and `tools/srx-xtask`.
* **Reason for Rejection:** Out-of-process invocation of pinned `n-minus-1/srx-verify` preserves zero tool dependencies.

### Alternative D: Store Bootstrap State Inside `srx-kernel.db` or Put `SSHSIG` in `DSSE`

* **Pros:** Reuses SQLite kernel tables or Git SSH signatures directly.
* **Cons:** Ties bootstrap anti-rollback state to `srx-kernel.db` migrations (`v1 -> v21`). Mixes Git transport keys with `in-toto` provenance envelopes.
* **Reason for Rejection:** Sidecar `bootstrap-state.toml` keeps bootstrap state out of `srx-kernel.db`. Note that [updater.md](./updater.md) uses `crates/srx-policy/src/hub.rs`, while Checkpoint `0C` Waves 1–2 extended `crates/srx-verify/src/dsse.rs`. Checkpoint `0C-B` tracks unifying both onto `hub.rs`.

### Alternative E: Require Diverse Double-Compiling (`rustc` vs. Alternate Compiler) in `0C`

* **Pros:** Defends against Ken Thompson trusting-trust compiler backdoors.
* **Cons:** As of `2026-12-31`, no alternate compiler supports Rust `1.92+` and `Edition 2024` for production builds.
* **Reason for Rejection:** Deferred to a future reproducible-build RFC once an alternate compiler supports the workspace baseline.

## Strategic Analysis Frameworks

### 1. SWOT Analysis

* **Strengths:** Reuses `crates/srx-verify/src/dsse.rs`, `srx-policy/src/paths.rs`, `srx-flow` locks, `srx-audit.db` v1, and `.srx/allowed_signers` with zero new crates or tables.
* **Weaknesses:** Requires manual human Ed25519 signing during `G -> G+1` promotion. Adds initial setup of `$SRX_BOOTSTRAP_HOME`.
* **Opportunities:** Gives Sharbh verifiable self-hosting proof cards for enterprise CISOs and independent benchmarks.
* **Threats:** Compromised `N-1` key, malicious `build.rs` or proc-macro escape, or host-level tampering of `$SRX_BOOTSTRAP_HOME`.

### 2. STRIDE Threat Model

| Category | Threat | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Forged `bootstrap-manifest.dsse.json` or unsigned `MERGE_BASE` commit. | `ed25519_dalek` `DSSE` quorum check (`TrustRoot`) plus CI `git verify-commit` against `.srx/allowed_signers`. |
| **Tampering** | Candidate edit modifies its own verifier or swaps `n-minus-1/` via symlink. | External `0700`/`0555` bundle, `O_NOFOLLOW` and `O_NONBLOCK`, `(dev, ino)` match, and pinned constant-time SHA-256 pre-exec check. |
| **Repudiation** | Unrecorded self-host promotion or emergency `n-minus-2` fallback. | `BootstrapEvalReceipt` (`DSSE`), `Bootstrap-Receipt` Git trailer, and `srx-audit.db` `srx_bootstrap_v1` / `OperatorOverride` row. |
| **Information Disclosure** | Candidate `build.rs` reads `~/.ssh`, signing keys, or `*_TOKEN` env vars. | `env_clear()` allowlist, `srx-jail`, read-only `$SRX_BOOTSTRAP_HOME`, and `AirgapLocal` `--offline`. |
| **Denial of Service** | Bad `G+1` generation stalls all self-host merges. | Retained `n-minus-2` fallback slot, explicit `recover-n2`, and `< 5 s` `FREEZE` kill-switch. |
| **Elevation of Privilege** | Diff touches `srx-policy` or `srx-flow` without review elevation. | Unified `is_bootstrap_protected_path` forces `[T1:TRUST]`, `N-1` judge, and `WalkthroughRequired`. |

### 3. Competitive Positioning and TCO

* **Differentiation:** Most agentic tools let an agent run tests and commit hooks from the modified worktree. Sharbh enforces an external, signed `N-1` judge with zero new runtime dependencies.
* **Resource cost:** `0 B` added daemon RSS. Verification runs only during `srx-flow step`, `promote-execute`, and CI `tdd-replay`.
* **Operational cost:** Zero SaaS custody fees. Maintainers pay only the time cost of one offline human signing step per verifier generation.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **Core maintainer (`Sarvex`):** Needs safe self-host runs so agents edit Sharbh and cannot weaken gates. Low switch cost via one `bootstrap init` command.
* **Security engineer / CISO:** Needs machine-checkable proof that agent builds cannot approve themselves. Produces `in-toto`/`DSSE` evidence that supports `SOC 2` change-control audits.
* **External contributor:** Submits PRs against `CiTier 1` without local signing keys. Zero added friction.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Effect | Detection | Mitigation | Severity |
| :--- | :--- | :--- | :--- | :--- |
| Corrupt or modified `n-minus-1` binary | Judge fails or behaves wrongly | Pre-exec SHA-256 mismatch or `(dev, ino)` drift | Refuse execution; halt `step`; human runs `recover-n2` or reinstalls from signed tag | High |
| Compromised Ed25519 generation key | Forged verifier manifest | External audit or anomaly alert | Add key to `TrustRoot::revoked_key_ids`; flip `FREEZE`; rotate `quorum_m` | Critical |
| Candidate `build.rs` tries network or `~/.ssh` | Secret leak or remote fetch | `srx-jail` / `AirgapLocal` deny and scrubbed env test | `--offline`, `env_clear()`, read-only mounts, no signing keys in sandbox | Critical |
| Path list drift between `srx-policy` and `srx-xtask`/`srx-flow` | Protected path misses `[T1:TRUST]` | Golden parity test fails in `CiTier 1` | Single golden fixture table tested across all three crates | High |
| Missing `bootstrap-state.toml` or clock rollback | Potential downgrade acceptance | Schema/epoch check fails closed | Reject missing state in `SRX_SELF_HOST=1`; enforce `min_generation` floor | Medium |
| Broken `G+1` binary rejects valid changes | Merge queue stalls | Consecutive `ToolchainFault` reports | Human runs `srx-flow bootstrap recover-n2 --reason <text>` | Medium |

### 6. Go-to-Market (GTM) Strategy

* **Trust artifact:** Publish signed `BootstrapEvalReceipt` examples alongside `ADEMark` and `cagebench` receipts on `sharbh.dev` (`0 B JS` proof pages).
* **Enterprise wedge:** Give design partners one reproducible self-host audit command (`srx-verify bootstrap-manifest --verify`) aligned with `in-toto` v1 and `DSSE` v1.0.
* **Open-core posture:** Keep Checkpoint `0C` completely `Apache-2.0` with zero cloud dependency or licensing wall ([ADR-0020](../adr/0020-commercial.md)).

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This RFC |
| :--- | :--- | :--- | :--- |
| [`in-toto` (`W2967772953`)](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Cryptographic layouts and link attestations ground `BootstrapManifestPredicate` and `BootstrapEvalPredicate`. |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Test-overfitting risks ground external `N-1` judging and `merge_base + ΔT` isolation. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `adopt` | [verification](../research/verification.md) | Hardened checker testing grounds independent dual-generation evaluation on protected verifier paths. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | Property-based testing grounds `proptest` fuzzing of `DSSE` bootstrap parsers and path canonicalizers. |

## Detailed Implementation Plan

### Target Files to Create or Modify

#### 1. `crates/srx-policy/src/paths.rs` (Modify)

* **Scope:** `L0` policy path matching.
* **Proposed Changes:** Add `pub fn is_bootstrap_protected_path(rel_path: &str) -> bool`. Reuse `is_review_protected_path(rel_path)` and add `tools/srx-xtask/`, `tools/srx-flow/`, `tools/srx-docgen/`, `crates/srx/`, `crates/srx-agent/`, `crates/srx-llm/`, `crates/srx-wasm/`, and `crates/srx-proxy/`. Keep all fail-closed BiDi, control, traversal, and Windows ADS checks.

#### 2. `crates/srx-verify/src/dsse.rs` (Modify)

* **Scope:** `L1` `ed25519_dalek` `DSSE` v1.0 attestation library.
* **Proposed Changes:** Add `SHARBH_BOOTSTRAP_PREDICATE_V1`, `SHARBH_BOOTSTRAP_EVAL_PREDICATE_V1`, `BootstrapBinaryDigest`, `BootstrapManifestPredicate`, and `BootstrapEvalPredicate` (all `#[serde(deny_unknown_fields)]`). Add `export_bootstrap_manifest_json`, `verify_bootstrap_manifest_json`, `export_bootstrap_eval_bundle_json`, and `verify_bootstrap_eval_bundle_json`. Reuse `OfflineProofBundle`, `TrustRoot`, `verify_trust_root`, `NonceReplayStore`, `dsse_pae`, and secret/BiDi scanners. Reject `SSHSIG` inside `DSSE` envelopes.

#### 3. `crates/srx-verify/src/main.rs` (Modify)

* **Scope:** `srx-verify` CLI binary.
* **Proposed Changes:** Add subcommands `bootstrap-manifest` (`--emit`, `--verify`, `--trust-root`, `--min-generation`, `--json`) and `bootstrap-eval` (`--manifest`, `--base`, `--candidate`, `--tree`, `--protected-paths`, `--static-ok`, `--sandbox-ok`, `--out`, `--json`). Enforce `O_NOFOLLOW | O_NONBLOCK` file reads.

#### 4. `tools/srx-xtask/src/tdd.rs` (Modify)

* **Scope:** Zero-dependency CI/local TDD judge.
* **Proposed Changes:** Expand `is_trust_sensitive_path` to mirror `is_bootstrap_protected_path` exactly. When `SRX_BOOTSTRAP_MANIFEST` is set, check `SRX_GATE_VERIFY_BIN` digest against the manifest before `verify-range` runs.

#### 5. `tools/srx-flow/src/guard.rs`, `tools/srx-flow/src/queue.rs`, and `tools/srx-flow/src/main.rs` (Modify)

* **Scope:** Zero-dependency Refinery launcher and CLI.
* **Proposed Changes:** Mirror `is_bootstrap_protected_path` inside `guard.rs`. Add `$SRX_BOOTSTRAP_HOME` resolution (reject inside repo/worktrees), `0700`/`0555`/`0600` permission checks, `O_NOFOLLOW | O_NONBLOCK` + `(dev, ino)` + constant-time SHA-256 pre-exec checks, `bootstrap-state.toml` anti-rollback parser (`<= 16 KiB`), and `FREEZE` check. Update `eval_subset` to run `N-1` static checks before `cargo` and clear the environment to the allowlist. Reject candidate `cargo xtask` and repo `--verify-cmd` when `SRX_SELF_HOST=1` or protected paths match. Attach `Bootstrap-Receipt: blake3:<hex>` in `promote_manifest` and `promote_execute`. Add `srx-flow bootstrap <status|verify|promote-slot|recover-n2|freeze>`.

#### 6. `.github/workflows/ci.yml` (Modify)

* **Scope:** `tdd-replay` CI job.
* **Proposed Changes:** Verify `MERGE_BASE` commit SSH signature via `git verify-commit` against `.srx/allowed_signers` before checkout into `$RUNNER_TEMP/srx-gate-src`. Build `srx-flow` beside `srx-xtask` and `srx-verify`. Record SHA-256 digests and run with the scrubbed env allowlist.

#### 7. New Test Suites (Create)

* `crates/srx-policy/tests/bootstrap_paths.rs`: Verify superset coverage, traversal/BiDi/ADS rejection, and shared golden parity fixture.
* `crates/srx-verify/tests/bootstrap_dsse.rs`: Verify `DSSE` round-trip, `quorum_m`, revoked keys, `min_generation` rollback rejection, `SSHSIG` rejection, replay nonce detection, and `LinearSecretMatcher` redaction.
* `tools/srx-flow/tests/bootstrap_launcher.rs`: Verify symlink/permission rejection, repo-local `$SRX_BOOTSTRAP_HOME` rejection, `FREEZE` halt, env-var stripping, candidate `--verify-cmd` denial, `n-minus-2` recovery guard, and `Bootstrap-Receipt` trailer formatting.
* `tools/srx-xtask/tests/bootstrap_parity.rs`: Verify zero drift between `is_trust_sensitive_path` and `srx-policy` golden parity fixture.

### Verification Plan

* **Build & Hygiene:**
  * `cargo check -p srx-policy -p srx-verify`
  * `cargo check --manifest-path tools/srx-xtask/Cargo.toml`
  * `cargo check --manifest-path tools/srx-flow/Cargo.toml`
  * `cargo xtask arch check --strict` (zero new crates, zero upward edges)
  * `cargo xtask docs check && cargo xtask research check && cargo xtask validate`
* **Unit & Integration Tests:**
  * `cargo test -p srx-policy --test bootstrap_paths`
  * `cargo test -p srx-verify --test bootstrap_dsse`
  * `cargo test --manifest-path tools/srx-flow/Cargo.toml --test bootstrap_launcher`
  * `cargo test --manifest-path tools/srx-xtask/Cargo.toml --test bootstrap_parity`
* **Exit Gate:**
  * `100%` pass across all four test suites on macOS, Linux, and Windows.
  * `0` symlink/permission/env-leak escapes across adversarial launcher tests.
  * `0` unverified `MERGE_BASE` checkouts accepted by `tdd-replay`.
  * `0` new Track A crates, `0` new `srx-kernel.db` tables, `0` new `srx-audit.db` DDL changes, `0` external deps added to `srx-flow` or `srx-xtask`.

### Implementation Status

* **Wave 1 (`4f79df316`):** Implemented `.srx/bootstrap-protected-paths.golden`, `srx-policy::is_bootstrap_protected_path`, `srx-verify` `DSSE` v1.0 bootstrap manifests and eval receipts, and CLI subcommands (`bootstrap-manifest`, `bootstrap-eval`).
* **Wave 2A (`7be4016bd`):** Implemented `srx-xtask` `is_trust_sensitive_path` parity and manifest digest verification, `srx-flow` `bootstrap` launcher (`resolve_bootstrap_home`, permissions, `O_NOFOLLOW`, `FREEZE`, `promote-slot`, `recover-n2`, scrubbed env, `Bootstrap-Receipt` trailer), and `.github/workflows/ci.yml` `tdd-replay` `git verify-commit` signature verification.
* **Wave 2B (Round 1 EGM hardening):** Pinned `$BASE_SHA:.srx/allowed_signers` and added `tools/srx-flow/**` cache key plus `CARGO_INCREMENTAL=0` in `.github/workflows/ci.yml`; added mandatory per-binary SHA-256 pins (`srx_xtask_sha256`, `srx_verify_sha256`, `srx_flow_sha256`) in `BootstrapState` checked before executing `n-minus-1/srx-verify`; added ephemeral `0700` sandbox `HOME` and Git config isolation in `queue.rs::eval_subset`; removed nonexistent `crates/srx-proxy` and `crates/srx-xtask` paths and added `srx-sandbox-sys`, `srx-proto-sys`, and `tools/srx-pqc-sys`; synced `KERNEL_V21_DDL` (`94` tables), `ADR-0045`, `STRIDE` table formatting, and `0C-B` deferrals.
* **Checkpoint `0C-B` Wave 1 (`17ef46864`):** Consolidated bootstrap `DSSE` signing and verification onto `srx-policy::hub`. Added `BootstrapExtV1` (`"srx_bootstrap_v1"`), `BOOTSTRAP_ORG_SCOPE` (`"bootstrap:selfhost"`), `enqueue_bootstrap_audit`, and `is_bootstrap_selfhost_frozen`. Added `quorum_m >= 2` verification, `SqliteNonceReplayStore` persistence, and `srx-verify` CLI flags (`--signing-key-hex-env` repeatable, `--min-quorum`, `--nonce-db`, `--kernel-db`).
* **Checkpoint `0C-B` Wave 2 (`dc0354f1e`):** Added `srxd::DaemonRuntime::is_bootstrap_selfhost_frozen` and `"srx_bootstrap_v1"` audit emission on `'bootstrap:selfhost'` freeze and clear RPCs. Added `< 5 s` process-group `FREEZE` termination (`run_command_bounded_with_freeze`), strict cross-OS sandbox dirs and env (`tmp/`, `xdg-config/`, `xdg-cache/`, `NO_COLOR=1`, `CARGO_NET_OFFLINE=true`), and `srx-flow` CLI forwarding (`--min-quorum`, `--nonce-db`, `--kernel-db`).
