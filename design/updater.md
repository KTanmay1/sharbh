# Sharbh Release Code Signatures and Updater Rollback Architecture

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-30
* **Version:** `0.0.1`
* **Status:** Draft
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Switchblade RFC](./switchblade.md) | [Plugin Ecosystem](./plugins.md) | [Testing Architecture](./testing.md) | [Roadmap](./roadmap.md) | [ADR-0014: Dedicated Platforms](../adr/0014-platforms.md) | [ADR-0015: Unified Plugin Ecosystem](../adr/0015-plugin.md) | [ADR-0019: Licensing](../adr/0019-licensing.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [Protocol Spec](../specs/proto.md) | [Sandbox Spec](../specs/sandbox.md) | [Kernel Spec](../specs/kernel.md) | [Consolidated Review](./reviews/updater/consolidated_review_report.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| **SSHSIG** | OpenSSH detached signature (`namespaces="file"` or `"file,git"`) that `crates/srx/src/update.rs` checks in pure Rust. |
| **TUF** | The Update Framework role model (`root`, `targets`, `snapshot`, `timestamp`, `revocation`) from [ADR-0014](../adr/0014-platforms.md). |
| **DSSE v1 PAE** | Dead Simple Signing Envelope version 1 Pre-Authentication Encoding signed with Ed25519 in `crates/srx-policy/src/hub.rs`. |
| **StaticHubSnapshot** | Single signed `< 2 MiB` JSON envelope in `crates/srx-proto/src/hub.rs` that holds TUF role metadata. |
| **Release Root** | Disjoint `M-of-N` (`>= 2-of-3`) Ed25519 TUF root dedicated to OS release binaries, separate from Hub catalog keys. |
| **ocpatch-v1** | Signed single-buffer binary delta format (`OCPATCH1`, `<= 128 MiB`) in `crates/srx-sandbox/src/updater.rs`. |
| **Boot Watchdog** | Transient `N-1` trial monitor plus `srxd` retry counter that reverts after three failed starts inside `60 s`. |
| **Rollback Slot** | Retained `N-1` files (`.prev` sibling binaries and directory tree) from the last healthy standalone release. |
| **Non-Rewindable Security State** | Monotonic SQLite state (`plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, `paired_devices.revoked`) and `srx-audit.db`. |
| **AirgapLocal** | Default network tier that permits only local loopback traffic and denies outbound release fetches. |
| **OrgMdm** | Signed operator policy envelope (`OrgMdmEnvelopeV2` in `crates/srx-policy/src/quorum.rs`) that tightens channels, mirrors, and floors. |
| **Track A / Track B** | `Track A` is the frozen `44`-crate Sharbh workspace (`17` excluded `tools/*` crates). `Track B` holds `./prangri` and `./shulni`. |
| **FF-250** | Feature requirement for OS Copy-on-Write (CoW) `.pre-v<N>.bak` SQLite backups held before forward schema migrations. |
| **InstallOrigin** | Enum in `crates/srx/src/update.rs` that identifies Homebrew, macOS `.app`, Scoop, system package, Cargo, or standalone installs. |
| **BiDi** | Unicode bidirectional override and invisible format characters blocked on paths, filenames, mirrors, and logs. |
| **FULL-sync Receipt** | Append-only audit row written to the frozen 7-table `srx-audit.db` database under `PRAGMA synchronous = FULL`. |

## Overview

This RFC defines the `v0.2.0+` release code-signature and updater rollback architecture for Sharbh. It unifies [update.rs](../crates/srx/src/update.rs), [hub.rs](../crates/srx-policy/src/hub.rs), [sigstore.rs](../crates/srx-policy/src/sigstore.rs), [hub_download.rs](../crates/srx-sandbox/src/hub_download.rs), [updater.rs](../crates/srx-sandbox/src/updater.rs), and [release.yml](../.github/workflows/release.yml).

All runtime work stays inside the frozen `44` active Track A crates under [AGENTS.md](../AGENTS.md). It adds no 45th crate, no Track A to Track B edge, and no change to `srx-audit.db` DDL. `tools/srx-xtask` stays zero-dependency orchestration.

This document splits out the updater RFC item from Stage 8 of [switchblade.md](./switchblade.md).

## The Problem

Seven gaps exist on `origin/main` across release signatures, updates, and rollback:

1. **No freeze or rollback defense:** `crates/srx/src/update.rs` checks `SHA256SUMS.sig` with `SSHSIG`. The envelope lacks expiry dates, monotonic epochs, and `TUF` `timestamp` checks. An attacker can replay an old signed feed without a time limit.
2. **Incomplete `N-1` backup and no watchdog:** On Unix, `apply_standalone_archive` deletes `.sharbh-old-*` and does not back up `bin/srx`. On flat/Windows layouts, it deletes `{name}.old`. Operators have no `srx update rollback` command or automatic crash recovery.
3. **Unsafe schema-downgrade boundary:** `srx-kernel.db` runs `KERNEL_SCHEMA_VERSION = 16` (`85` tables) with `24 h` `FF-250` CoW `.pre-v<N>.bak` backups. `srx-audit.db` stays separate with `7` frozen tables and `14` triggers. A binary rollback without backup reconciliation can break schema reads or rewind `plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, and `paired_devices.revoked`.
4. **Disconnected `ocpatch-v1` delta engine:** `crates/srx-sandbox/src/updater.rs` implements `OcpatchManifest` (`enabled_by_opt_in = false`) and `encode_ocpatch_v1`. `IdentityDecompressor` rejects `Zstd`, and `UpdaterPolicy::default()` uses port `0`, which `is_loopback_proxy_url` rejects.
5. **Partial native code signatures in release CI:** `macos.rs` runs `codesign`, `notarytool`, and `stapler` on `dmg_path` only, and skips `.pkg`/`Sharbh.app`. `windows.rs` runs `signtool` on `.exe` only and skips `.msi`. `release.yml` build jobs lack `environment: release` and `--require-signed`.
6. **Static signer list and unguarded `--signers`:** `DEFAULT_ALLOWED_SIGNERS` embeds three static Ed25519 keys. `DEFAULT_TRINITY_TUF_ROOT_JSON` uses `threshold: 1` for Hub catalogs, separate from a `>= 2-of-3` release root. `--signers` is not restricted under `OrgMdm`.
7. **Direct subprocess calls and extraction hazards:** `resolve_online_tag` runs `gh release list` before `curl`, which bypasses `AirgapLocal`. `extract_archive` runs `tar`, `unzip`, and PowerShell `Expand-Archive` (which skips listing checks) with no `MAX_EXTRACTED_TOTAL_BYTES` cap. `verify_staged_tree_safe` runs only after extraction finishes.

## Goals

* **G-1 (Freeze and rollback defense):** Make `TUF`/`DSSE v1 PAE` the authoritative anti-freeze envelope under a disjoint `>= 2-of-3` Release Root. Emit `SSHSIG` for `v0.1.x` compatibility and bind allowed SSH key digests inside `TUF`.
* **G-2 (Deterministic `N-1` rollback):** Keep one healthy `N-1` slot per standalone install prefix. Provide `srx update rollback` and a transient `Boot Watchdog` for three crashes inside `60 s`.
* **G-3 (Non-rewindable security state):** Keep release `TUF` state outside the evolving `srx-kernel.db` schema. Preserve `plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, `paired_devices.revoked`, and `srx-audit.db` across rollbacks.
* **G-4 (Confinement and `OrgMdm` control):** Remove `gh` and direct `curl` calls. Reuse `hub_download.rs` with explicit opt-in egress, `ConstantTimeEq` digests, `O_NOFOLLOW` reads, and fail-closed `OrgMdm` channel/mirror checks.
* **G-5 (Mandatory native release signatures):** Require macOS `.dmg`/`.pkg`/`.app` notarization and staples, Windows `.exe`/`.msi` Authenticode with RFC 3161 timestamps, and `OfflineSigstoreBundle` provenance on GA tags. Check native signatures before `staged_srx --version`.
* **G-6 (Zero-daemon footprint):** Run updates only on explicit `srx update` commands (`enabled_by_opt_in = false` by default). Keep idle updater daemon RSS at `0 B`.

## Non-Goals

* **NG-1:** Do not add silent background auto-updates or a persistent updater daemon.
* **NG-2:** Do not add a 45th Track A crate (`srx-updater`) or add dependencies to `tools/srx-xtask`.
* **NG-3:** Do not override OS package managers when `InstallOrigin` is `HomebrewFormula`, `Scoop`, `SystemPackage`, or `Cargo`.
* **NG-4:** Do not modify the frozen seven-table `srx-audit.db` schema.
* **NG-5:** Do not add Track A dependencies on Track B (`./prangri` or `./shulni`).
* **NG-6:** Do not ship unsigned binary fallback flags (`--allow-unsigned-update`).
* **NG-7:** Do not ship `ocpatch-v1` delta plumbing in `v0.2.0` while only `IdentityDecompressor` exists. Defer delta integration to `v0.3.0` with pure-Rust `zstd`.

## Critical User Journeys (CUJs)

### CUJ 1: Verified Standalone Update with Dual Envelope

* **Given:** A developer runs a standalone `v0.2.0` install and passes `--allow-update-egress` for one update call.
* **When:** The developer runs `srx update --yes --allow-update-egress`.
* **Then:** `srx` fetches the signed `ReleaseTrustBundle`, `SHA256SUMS`, `SHA256SUMS.sig`, and full archive via `hub_download.rs` policy checks. It verifies `TUF` monotonicity, `SSHSIG`, and cross-envelope equality. It verifies the native platform signature before `staged_srx --version`. It promotes the healthy release to `.prev`, stages `N`, and runs the transient trial monitor.

### CUJ 2: Automatic `Boot Watchdog` Rollback Without Security Rewind

* **Given:** A standalone install upgrades from `v0.2.0` (`N-1`, schema `16`) to `v0.2.1` (`N`, schema `17`). After the swap, `plugin_revocations` records a new CRL tombstone.
* **When:** `srxd` crashes three times inside `60 s` before it commits `boot_healthy = true`.
* **Then:** The `N-1` transient trial monitor stops `srxd` and acquires `update.lock` plus `DbCustodyLock`. It writes a `pending_reapply = true` `0600` recovery journal. It restores `N-1` and the `FF-250` `.pre-v17.bak` backup, deletes `-wal`/`-shm`/`-journal`, and replays all non-rewindable security rows. It appends a `FULL-sync Receipt` (`CheckpointEvent`) to `srx-audit.db` and leaves the revoked plugin blocked.

### CUJ 3: Air-Gapped `OrgMdm` Offline Update

* **Given:** An enterprise host runs under `AirgapLocal` with `OrgMdmEnvelopeV2` pinned to an internal mirror origin and custom Release Root.
* **When:** An operator runs `srx update --from-dir /media/sharbh-v0.2.1 --yes --verify-provenance`.
* **Then:** `srx` blocks all network calls. It checks that `--from-dir` holds only symlink-free regular files. It verifies `ReleaseTrustBundle`, `SSHSIG`, `OfflineSigstoreBundle` provenance, and `OrgMdm` rules, warns on stale offline `timestamp`, and applies the update atomically.

### CUJ 4: Signed macOS, Windows, and Linux GA Release Pipeline

* **Given:** A maintainer pushes signed release tag `v0.2.0` to start `.github/workflows/release.yml`.
* **When:** `build-macos`, `build-windows-x64`, `build-windows-arm64`, and `assemble-and-release` run under `environment: release`.
* **Then:** macOS `.app`, `.dmg`, and `.pkg` pass inside-out `codesign --options runtime --timestamp`, `notarytool`, `stapler`, and `spctl --assess`. Windows `.exe` and `.msi` pass `signtool sign` with DigiCert RFC 3161 timestamps and `signtool verify /pa /all`. Missing signing secrets fail the GA tag job closed.

## Technical Plan (Architecture)

```mermaid
flowchart TD
    CI["release.yml (v0.2.0+ tag, environment: release)"] --> Native["Native Sign: macOS notarize+staple, Windows Authenticode"]
    CI --> Prov["OfflineSigstoreBundle (attest-build-provenance)"]
    CI --> Bundles["Full Archive + SHA256SUMS"]
    Bundles --> SSH["SSHSIG v1 detached signature"]
    Bundles --> TUF["ReleaseTrustBundle (StaticHubSnapshot + root_chain, 2-of-3)"]
    Native --> Client["srx update (hub_download.rs or --from-dir)"]
    Prov --> Client
    SSH --> Client
    TUF --> Client
    Client --> Verify["Verify TUF + SSHSIG + cross-envelope + native sig"]
    Verify --> State["Check .srx-update-state.toml (monotonic sidecar)"]
    State --> Swap["Stage N, guard N-1, run transient trial monitor"]
```

### 1. Disjoint `TUF`/`DSSE` Release Root, Rotation Chain, and `SSHSIG` Binding

* **Reuse `StaticHubSnapshot`:** Wrap existing `StaticHubSnapshot` (`crates/srx-proto/src/hub.rs`) in `ReleaseTrustBundle` with `root_chain: Vec<HubDsseEnvelope>` (`<= 16` links). Place `allowed_ssh_key_sha256s` inside signed `ReleaseTargetMetadata` under `HubTargetDigest`. Keep `DEFAULT_TRINITY_TUF_ROOT_JSON` (`threshold: 1` Hub catalog) unchanged.
* **Disjoint `>= 2-of-3` Release Root:** Pin separate offline Ed25519 keys for OS releases (`threshold >= 2-of-3` on `stable` GA). Persist the full verified active `TufRootMetadata` JSON inside `<prefix>/.srx-update-state.toml`, never only its hash.
* **Sequential `N -> N+1` rotation:** Anchor verification at `max(compiled_root, persisted_active_root)`. Verify every link `v -> v+1` in `root_chain` with `verify_dsse_threshold`. Reject jumps that skip intermediate root versions.
* **Cross-envelope equality:** Require exact match across `SHA256SUMS`, `channel-<ch>.json`, and `TUF` `targets` for `version`, `channel`, `target` triple, and archive SHA-256 (`subtle::ConstantTimeEq`).
* **Unified key revocation:** Match `TufRevocationMetadata::revoked_key_ids` by raw Ed25519 public key SHA-256 hex digest across `TUF` (`root`, `revocation`, `timestamp`, `snapshot`, `targets`) and `SSHSIG`. Emit `SHA256SUMS.sig` for `v0.1.x` compatibility; in `v0.2.0+` clients, verify `SSHSIG` against `allowed_ssh_key_sha256s` from `TUF` (or compiled `DEFAULT_ALLOWED_SIGNERS` when transitioning from `v0.1.x`).
* **Override gate:** Forbid `--signers` and custom Release Root overrides under `OrgMdm`. Outside `OrgMdm`, require explicit confirmation and emit an `OperatorOverride` audit receipt.
* **Split clock-skew policy:** Online fetches enforce `generated_utc_secs <= effective_now + 300` and `expires_utc_secs > effective_now`, where `effective_now = max(system_utc, last_verified_utc_secs)`. Never compare monotonic `Instant` against UTC timestamps across reboots. Enforce per-role max TTLs (`timestamp` `7 d`, `snapshot` `30 d`, `targets` `90 d`, `root` `365 d`). Offline `--from-dir` warns on stale `timestamp` but rejects any `(targets_version, snapshot_version, revocation_epoch)` regression. Recover from erroneous future-clock poisoning via explicit operator reset with `OperatorOverride` receipt (keeping version/epoch counters intact).
* **Provenance reuse:** Verify GitHub `attest-build-provenance@v4` bundles with existing `crates/srx-policy/src/sigstore.rs` (`OfflineSigstoreBundle`). Make `--verify-provenance` opt-in for `v0.2.0` air-gapped bundles that omit transparency logs and mandatory when `OrgMdm` requires it.
* **`OrgMdm` Cedar control:** Reuse `crates/srx-policy/src/quorum.rs` (`OrgMdmEnvelopeV2`). Add `action UpdateRelease` in `crates/srx-policy/schema/srx.cedarschema`, `policies/baseline.cedar`, and `engine.rs` with pre-computed `belowMinSemver: Bool` from Rust. Load `OrgMdm` directly and fail closed when `srxd` is offline. Match mirror prefixes by parsed origin (`scheme`, `host`, `port`) plus path `/` boundary. Exclude repo `.srx/config.toml` from CWD during `srx update`.

### 2. Transport Confinement and Safe Archive Extraction

* **Remove `gh` bypass:** Delete `gh release list` from `resolve_online_tag` in `crates/srx/src/update.rs`.
* **Reuse `hub_download.rs`:** Route online fetches through an explicit one-shot adapter over `crates/srx-sandbox/src/hub_download.rs` (works even when `srxd` is dead, zero daemon dependency). Allow only `https://github.com/Tantrh/sharbh/releases/download/`, GitHub's `objects.githubusercontent.com` redirect target, or `OrgMdm`-approved exact mirror origins. Deny outbound egress under `AirgapLocal` unless the operator passes `--allow-update-egress`.
* **Bounded archive checks (`v0.2.0`):** Validate tar and zip listings **before** extraction on both Unix and Windows (replace unvalidated PowerShell `Expand-Archive`). Enforce `MAX_ARCHIVE_BYTES = 256 MiB`, `MAX_EXTRACTED_TOTAL_BYTES = 512 MiB`, `MAX_STAGED_DEPTH = 16`, and `MAX_ARCHIVE_ENTRIES = 4,096`. Reject symlinks, hardlinks, `..`, leading `-`, absolute paths, FIFOs, devices, and BiDi/control characters.
* **Subprocess-free extraction (`v0.2.x`):** Replace external `tar` and `unzip` with vetted pure-Rust archive crates after `deny.toml` license review.
* **Feed file safety:** Open `channel-<ch>.json`, `SHA256SUMS`, `SHA256SUMS.sig`, and `ReleaseTrustBundle` with `O_NOFOLLOW` + `fstat` identity match. Compare SHA-256 digests with `subtle::ConstantTimeEq`.

### 3. Atomic `N-1` Rollback Slot and Inverted `Boot Watchdog`

```mermaid
flowchart LR
    HealthyN1["Healthy (N-1)"] -->|"srx update --yes (verified)"| Swapping["Swapping (phase saved before rename)"]
    Swapping -->|"native sig + smoke --version ok"| Trial["Trial N (attempts 0..2)"]
    Swapping -->|"verify or smoke failed"| HealthyN1
    Trial -->|"10 s + PING + DB ok"| Committed["Committed N (boot_healthy = true)"]
    Trial -->|"crash (attempts below 3 in 60 s)"| Trial
    Trial -->|"3 crashes in 60 s"| Watchdog["Auto Watchdog (CheckpointEvent)"]
    Committed -->|"srx update rollback"| Manual["Manual Rollback (OperatorOverride)"]
    Watchdog --> Reconcile["DB backup + replay security journal"]
    Manual --> Reconcile
    Reconcile --> HealthyN1
```

* **Unix slot layout (standalone):**
  * Active: `<prefix>/bin/srx` and `<prefix>/libexec/sharbh/` (contains `srxd` and workers).
  * Retained `N-1`: `<prefix>/bin/srx.prev` and `<prefix>/libexec/sharbh.prev/`.
  * State and lock: `<prefix>/.srx-update-state.toml` (`0600`) and `<prefix>/.srx-update.lock` (`AdvisoryFileLock`).
* **Windows slot layout (standalone):**
  * Active: all `.exe`, `.dll`, and asset files tracked in `replaced_files` inside `<prefix>`.
  * Retained `N-1`: sibling `.prev` files for every replaced entry.
  * State and lock: `<prefix>/.srx-update-state.toml` and `<prefix>/.srx-update.lock` with per-user DACLs. Stop `srxd` before swap and apply bounded retry backoff on `ERROR_SHARING_VIOLATION`.
* **Guarded promotion:** Promote `active -> .prev` only when `phase == Committed && boot_healthy == true`. If a hotfix updates an uncommitted trial, keep `.prev` pinned to the last healthy release.
* **Crash-safe state file:** Store `schema_version = 1`, `phase` (`Idle | Staging | Swapping | Trial | Committing | Committed | RollingBack | RolledBack | RollbackFailed`), `active_version`, `previous_version`, `active_schema_version`, `previous_schema_version`, `boot_attempts`, `first_trial_start_utc_secs`, `boot_healthy`, `last_backup_path` (direct child of `<state_dir>`), `last_rollback_reason`, `pending_audit_receipt`, `last_verified_utc_secs`, `min_allowed_semver`, `active_root_json`, and `replaced_files`. Enforce `#[serde(deny_unknown_fields)]`, `<= 64 KiB`, `O_NOFOLLOW`, `fstat`, and BiDi checks.
* **No double-increment, zero-daemon idle:** Keep the known-good `N-1` `srx` process as a **transient** trial parent for `10–60 s` during `srx update --yes` (then exit to `0 B` idle RSS). Only the single `srxd` daemon starter holding `srxd.trial.lock` increments `boot_attempts`. Both callers serialize on `.srx-update.lock`: the transient parent handles pre-`main()` aborts, and `srxd` handles post-`main()` restarts. Exclude `--once-ready-print`, `--version`, `--help`, and all read-only `srx` CLI calls.
* **Window rollover and loader floor:** If `60 s` pass since `first_trial_start_utc_secs` without `3` crashes, keep `phase = Trial` until `srxd` passes the health check (resetting only the crash counter after a clean manual restart). Document `srx.prev update rollback` for dynamic-loader crashes before `main()`.
* **Health commit and floor deferral:** Inside `srxd`'s `serve_daemon` task, commit `phase = Committed`, `boot_healthy = true`, `boot_attempts = 0`, and advance `min_allowed_semver` only after `10 s` uptime plus `CMD_PING` and a SQLite read/write check. If rollback crosses a security-floor bump, halt automatic rollback with a diagnostic; manual `--force-below-floor` requires non-`OrgMdm` plus `OperatorOverride`.
* **Audit receipt resilience:** Emit `FULL-sync Receipt` rows (`CheckpointEvent` for watchdog, `OperatorOverride` for manual rollback). If `srx-audit.db` is busy during rollback, save the receipt in `pending_audit_receipt` and flush it on the next clean `srxd` start.
* **Failed `N` cleanup:** Move failed `N` binaries to `.srx-failed-<ts>` (`0600` / user DACL). Prune `.srx-failed-*` and `.rolled-back-v*` entries older than `24 h` at the start of the next `srx update` command.

### 4. Non-Rewindable Security-Table Reconciliation on Schema Rollback

Because `.srx-update-state.toml` lives outside `srx-kernel.db`, release `TUF` epoch state never rewinds on any DB rollback. When `active_schema_version > previous_schema_version`:

1. **Acquire locks and stop daemons:** Stop `srxd` and acquire both `.srx-update.lock` and `DbCustodyLock`. Confirm zero live `srxd` processes hold the database.
2. **Checkpoint and snapshot security rows:** Checkpoint WAL and read all rows from `plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, `paired_devices` where `revoked != 0`, `scheduled_grants`, and `scheduled_grant_daily_spend` (`ADR-0046`, `KERNEL_V23`) into a bounded buffer (`<= 16 MiB`; fail closed if exceeded).
3. **Write recovery journal before swap:** Write and `fsync` `<state_dir>/security-rollback-journal.bin` (`0600` / user DACL, `pending_reapply = true`). Make `srx-store` refuse to open `srx-kernel.db` while this journal exists until replay finishes.
4. **Verify and swap backup:** Open `.pre-v<V_new>.bak` with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NOFOLLOW`, verify mode `0600`, `PRAGMA quick_check`, and `user_version == V_old`. Remove `-wal`, `-shm`, and `-journal` sidecars. Move `srx-kernel.db` to `.rolled-back-v<V_new>-<ts>` (`0600`) and rename the backup into place.
5. **Replay rows with lattice joins:** Open the restored DB and run `BEGIN IMMEDIATE`. Re-apply `plugin_revocations` (union of `BundleDigest` tombstones, `expires_ns` kept `NULL` for `BundleDigest`, max `epoch`), `plugin_taps` (max `root_version`, `snapshot_version`, `timestamp_version`, `crl_epoch`, `last_verified_ns`), `consumed_receipts` (union), `org_policy_state` (max monotonicity), and `paired_devices.revoked = 1`. Re-apply `scheduled_grants` (max `runs_used`, max `spent_micro_usd`, max `revocation_epoch`, union of non-null `revoked_ns` tombstones with earliest `revoked_ns`). Re-apply `scheduled_grant_daily_spend` (max `spent_micro_usd` per `(grant_id, day_utc)` and clear stale `reserved_micro_usd`). Run `COMMIT`, delete the journal, and run [plugins.md](./plugins.md) §4 plugin demotion.
6. **Same-schema or expired-backup cases:** If `active_schema_version == previous_schema_version`, skip DB swap. If `.pre-v<V_new>.bak` is missing (exempt the active `N-1` backup from `24 h` GC in normal operation), fail closed and print manual recovery instructions.
7. **Leave `srx-audit.db` untouched:** Never swap or truncate `srx-audit.db`.

### 5. Platform Native Code Signing, Notarization, and Verification

| Platform | CI Signing Gate (`.github/workflows/release.yml`, `environment: release`) | Client Verification Before `staged_srx --version` |
| :--- | :--- | :--- |
| **macOS** (`arm64`, `x86_64`, universal) | Inside-out `codesign --options runtime --timestamp` (no `--deep`). Run `notarytool submit --wait` and `xcrun stapler staple` on `.app`, `.dmg`, and `.pkg` (bare Mach-Os in `.tar.gz` cannot carry stapled tickets). Run `spctl --assess --type execute` in CI. Fail closed with `--require-signed` on non-draft `v*` tags. | Run offline `codesign --verify --strict` (plus `--deep` for `.app` bundles only) and check pinned Apple `Team ID`. Verify stapled ticket on `.app`/`.dmg`/`.pkg` without online `spctl` OCSP stalls under `AirgapLocal`. |
| **Windows** (`x64`, `arm64`) | Run `signtool sign /fd sha256 /tr https://timestamp.digicert.com /td sha256` on `.exe` **and** `.msi` (note: `scripts/sharbh.wxs` applies to desktop builds; CLI builds use `render_cli_wxs`). Run `signtool verify /pa /all`. Fail closed with `--require-signed` when `SHARBH_PFX_PATH` or `signtool` is absent. | Run `signtool verify /pa /all` if present, else PowerShell `Get-AuthenticodeSignature` with bounded timeout and pinned thumbprint (no hand-rolled PE PKCS#7). Fail closed under `OrgMdm` if verification cannot run. `.msi` `Program Files` installs map to `InstallOrigin::SystemPackage`. |
| **Linux** (`gnu`, `musl`) | `ReleaseTrustBundle` (`2-of-3` `TUF`/`DSSE`) + `SSHSIG v1` + GitHub `attest-build-provenance` (`OfflineSigstoreBundle`). | `srx-policy::hub` `TUF`/`DSSE` + `verify_sshsig_ed25519` + opt-in `--verify-provenance` (`OfflineSigstoreBundle`, mandatory under `OrgMdm`). |

> [!NOTE]
> Keep `APPLE_SIGN_IDENTITY`, `APPLE_NOTARY_PROFILE`, `SHARBH_PFX_PATH`, and `SHARBH_PFX_PASS` inside the protected GitHub `release` environment on `build-macos`, `build-windows-x64`, `build-windows-arm64`, and `assemble-and-release`. Never expose signing secrets to PR workflows.

## Alternatives Considered

### Alternative A: Drop `SSHSIG` Immediately at `v0.2.0`

* **Pros:** Single signature envelope and smaller parser surface.
* **Cons:** Breaks offline operators and `v0.1.x` clients that check `SHA256SUMS.sig` with `ssh-keygen -Y verify`.
* **Reason for Rejection:** Keep `SSHSIG` emitted through `v0.2.x` while binding its allowed key digests inside `TUF`/`DSSE` for compatible upgrades.

### Alternative B: Keep `SSHSIG` Only with an Ad-Hoc JSON Expiry Field

* **Pros:** Avoids `TUF` role separation in the release pipeline.
* **Cons:** Re-invents `TUF` roles as custom code, lacks key-compromise rotation, and diverges from [ADR-0014](../adr/0014-platforms.md).
* **Reason for Rejection:** Reuse of `srx-policy::hub` removes duplicate crypto code and unifies plugin and release trust.

### Alternative C: Silent Background Auto-Updater (Electron/Sparkle Model)

* **Pros:** Faster patch convergence for casual desktop users.
* **Cons:** Adds background egress (which violates `AirgapLocal`), uses resident memory, and interrupts active agent/PTY sessions without warning.
* **Reason for Rejection:** Explicit `srx update` keeps `0 B` idle RSS, `AirgapLocal` default, and operator control.

### Alternative D: Full Filesystem Snapshot Rollback

* **Pros:** Simple directory swap for both binaries and state.
* **Cons:** Rewinds `plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, `paired_devices.revoked`, and `srx-audit.db`.
* **Reason for Rejection:** Security-state rollback violates [ADR-0015](../adr/0015-plugin.md) and [ADR-0034](../adr/0034-rings.md).

### Alternative E: New 45th `srx-updater` Crate

* **Pros:** Isolates updater code in one crate.
* **Cons:** Violates the frozen `44`-crate Track A partition in [AGENTS.md](../AGENTS.md) and duplicates existing crate helpers.
* **Reason for Rejection:** All needed primitives already live inside `srx`, `srx-sys`, `srx-store`, `srx-sandbox`, and `srx-policy`.

## Strategic Analysis Frameworks

### 1. SWOT Analysis

* **Strengths:** Pure-Rust `SSHSIG`, `srx-policy::hub` `DSSE`/`TUF`, `srx-policy::sigstore`, `srx-policy::quorum`, `srx-sandbox/hub_download.rs`, `FF-250` CoW DB backups, and `0 B` idle RSS.
* **Weaknesses:** Requires Apple Developer ID and Windows code-signature infrastructure for GA tags; Windows locked-file swaps require retry backoff.
* **Opportunities:** Unified `TUF` trust across Hub plugins, weights, and releases simplifies audits and enterprise air-gapped mirrors.
* **Threats:** CI key theft, feed freeze/replay attacks, local clock changes, and incompatible SQLite migrations that cause boot loops.

### 2. STRIDE Threat Model

| Category | Threat | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Compromised release asset or forged `SHA256SUMS.sig`. | Disjoint `2-of-3` `ReleaseTrustBundle`, `SSHSIG` digest binding, cross-envelope equality, and native signatures before `staged_srx --version`. |
| **Tampering** | Symlink/hardlink swap or partial write in `<prefix>` or `.srx-update-state.toml`. | `O_NOFOLLOW`, `fstat` identity match, pre-extract listing checks, `OsFs::write_atomic_under` (`0600`/DACL). |
| **Repudiation** | Upgrade or rollback lacks audit record. | Append `FULL-sync Receipt` (`CheckpointEvent` or `OperatorOverride`) to frozen `srx-audit.db` (pending sidecar if busy). |
| **Information Disclosure** | Proxy credentials or private mirror URLs leaked in logs. | Route fetch via `hub_download.rs`, redact headers, and strip ANSI/BiDi before terminal output. |
| **Denial of Service** | Crash loop or gzip bomb during unpack. | Transient `3`-crash/`60 s` `Boot Watchdog`, `MAX_ARCHIVE_BYTES = 256 MiB`, `MAX_EXTRACTED_TOTAL_BYTES = 512 MiB`. |
| **Elevation of Privilege** | Rollback re-enables revoked plugins or violates `OrgMdm` floor. | Sidecar `.srx-update-state.toml`, journaled replay of all 7 non-rewindable SQLite tables, `OrgMdm` `UpdateRelease` gate. |

### 3. Competitive Positioning and TCO

* **Resource cost:** Sharbh uses `0 B` idle updater memory, zero background network egress, and zero JS runtime.
* **Security posture:** Unlike Electron/Squirrel or Sparkle, Sharbh keeps forward-only revocation state across binary and DB rollbacks.
* **Operational cost:** Operators pay zero third-party updater SaaS fees. Maintainers pay annual Apple Developer fees, Windows certificate/HSM costs, and offline `2-of-3` root ceremonies.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **Solo developer:** Wants verified upgrades and `< 2 s` `srx update rollback` target if a release breaks work. `v0.2.x` still accepts `SSHSIG`, so switching cost is zero.
* **Security engineer / `OrgMdm` admin:** Wants offline air-gapped bundles, pinned mirrors, `OfflineSigstoreBundle` provenance, and non-rewindable revocations. Setup is one `OrgMdmEnvelopeV2` plus Release Root config.
* **Release maintainer:** Wants one deterministic `cargo xtask release dist --require-signed` pipeline that fails closed on missing native signatures.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity (1-5) | Likelihood (1-5) | RPN | Detection | Mitigation |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Crash loop after schema migration | 5 | 2 | 10 | `Boot Watchdog` (`3` crashes / `60 s`) | Restore `N-1` + `.pre-v<N>.bak`, replay recovery journal. |
| Expired `TUF` `timestamp` offline | 3 | 3 | 9 | Check vs. `expires_utc_secs` | Warn on offline `--from-dir`; block version rollback. |
| Windows `ERROR_SHARING_VIOLATION` | 3 | 3 | 9 | Rename failure code | Stop `srxd`, bounded retry backoff, preserve `.prev`. |
| Corrupt `.srx-update-state.toml` | 4 | 1 | 4 | Strict TOML + `0600` check | Fail closed; print manual `srx.prev` recovery path. |
| Absent CI signing secret on GA tag | 5 | 1 | 5 | `--require-signed` gate | Hard fail `release.yml` before `gh release create`. |

### 6. Go-to-Market (GTM) Strategy

* **`v0.2.0`:** Ship `ReleaseTrustBundle` (`2-of-3`), sidecar `.srx-update-state.toml`, `N-1` rollback slot, transient `Boot Watchdog`, 7-table DB rollback journal, `hub_download.rs` fetch, and mandatory CI native signatures.
* **`v0.2.x`:** Replace `tar`/`unzip` subprocesses with vetted pure-Rust archive crates. Publish offline `OfflineSigstoreBundle` docs on `sharbh.dev`.
* **`v0.3.0`:** Integrate `ocpatch-v1` delta updates with a pure-Rust `zstd` `DeltaDecompressor` and optional `OrgMdm` staged fleet rollouts.

## Non-Functional Requirements

* **Verification latency (target):** Offline `TUF`/`DSSE` + `SSHSIG` verification finishes in `< 500 ms` on a cold CLI process.
* **Rollback latency (target):** `Boot Watchdog` or `srx update rollback` swaps `N-1` and replays security rows in `< 2 s` without OS CoW copy fallback.
* **Resource ceilings:** `0 B` idle daemon memory; `MAX_ARCHIVE_BYTES = 256 MiB`; `MAX_EXTRACTED_TOTAL_BYTES = 512 MiB`; `MAX_STAGED_DEPTH = 16`; `MAX_ARCHIVE_ENTRIES = 4,096`.
* **Security posture:** `#![forbid(unsafe_code)]`, `AirgapLocal` default, `0600` POSIX / user DACL on state and journals, `0700` stage directories, `O_NOFOLLOW` + `fstat`, and BiDi/control checks.
* **Auditability:** Zero DDL changes to `srx-audit.db`; all update and rollback actions emit `FULL-sync Receipt` rows.

## Detailed Implementation Plan

All changes stay inside the frozen `44` active Track A crates and `17` excluded `tools/*` crates (`tools/srx-xtask` stays zero-dependency).

### Wave A (`v0.2.0`): Disjoint Release Root, `ReleaseTrustBundle`, and `OrgMdm` Controls

1. **`Modify` [crates/srx-proto/src/hub.rs](../crates/srx-proto/src/hub.rs)** — Add `ReleaseTargetMetadata` (`#[serde(deny_unknown_fields)]`: `schema_version`, `channel`, `semver`, `target`, `min_allowed_semver`, `native_sig_kind`, `allowed_ssh_key_sha256s`). Add optional `#[serde(default, skip_serializing_if = "Option::is_none")] pub release: Option<ReleaseTargetMetadata>` to `HubTargetDigest` (Hub catalog snapshots leave `release` unset to stay compatible with `#[serde(deny_unknown_fields)]`). Add `ReleaseTrustBundle { snapshot: StaticHubSnapshot, root_chain: Vec<HubDsseEnvelope> }`. Keep `#![no_std]` clean (`serde_json` stays dev-dep/optional).
2. **`Modify` [crates/srx-policy/src/hub.rs](../crates/srx-policy/src/hub.rs)** — Add disjoint `DEFAULT_RELEASE_TUF_ROOT_JSON` (`threshold: 2` of `3`) separate from `DEFAULT_TRINITY_TUF_ROOT_JSON`. Add `verify_release_trust_bundle(...)` that reuses `verify_dsse_threshold`. Enforce `v -> v+1` `root_chain` steps anchored at `max(compiled_root, persisted_active_root)`, raw Ed25519 SHA-256 revocation across all roles, release-scoped `300 s` skew (`generated_utc_secs <= effective_now + 300`), and per-role max TTLs.
3. **`Modify` [crates/srx-store/src/kernel_db.rs](../crates/srx-store/src/kernel_db.rs)** — Add public `KernelStore` methods `snapshot_non_rewindable_security_rows(&self) -> Result<SecurityRowsSnapshot, KernelError>` and `reapply_non_rewindable_security_rows(&self, snapshot: &SecurityRowsSnapshot)` covering `plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, and `paired_devices.revoked`. Add `pending_reapply` recovery-journal check on `open`. Exempt the active `N-1` backup path from `24 h` GC. Leave `KERNEL_SCHEMA_VERSION` and `srx-audit.db` unchanged.
4. **`Modify` [crates/srx-policy/schema/srx.cedarschema](../crates/srx-policy/schema/srx.cedarschema), [engine.rs](../crates/srx-policy/src/engine.rs), and [baseline.cedar](../crates/srx-policy/policies/baseline.cedar)** — Add `action UpdateRelease` sharing `context: SecurityContext`. Add `belowMinSemver: Bool` (pre-computed in Rust) plus `updateChannel`, `updateMirrorOrigin`, and `updateFromDir`. Reuse `OrgMdmEnvelopeV2` from [quorum.rs](../crates/srx-policy/src/quorum.rs).
5. **`Modify` [specs/proto.md](../specs/proto.md), [specs/kernel.md](../specs/kernel.md), [adr/README.md](../adr/README.md); `Create` `adr/0043-updater.md` (new)** — Document `ReleaseTrustBundle`, sidecar `.srx-update-state.toml`, 5-table rollback replay, and `UpdateRelease`. Link [ADR-0014](../adr/0014-platforms.md) and [ADR-0015](../adr/0015-plugin.md).

### Wave B (`v0.2.0`): Shared `UpdateState`, `N-1` Slot, Transient `Boot Watchdog`, and `hub_download.rs` Fetch

6. **`Create` `crates/srx-sys/src/update_state.rs` (new); `Modify` [crates/srx-sys/src/lib.rs](../crates/srx-sys/src/lib.rs)** — Define `UpdateState`, `UpdatePhase`, `AdvisoryFileLock` (`.srx-update.lock`), `load_update_state` (`O_NOFOLLOW`, `<= 64 KiB`, `#[serde(deny_unknown_fields)]`), `save_update_state` (calls `OsFs::write_atomic_under(&NativeFs, &confined_dir, ...)` with `0600` / user DACL), and `rollback_standalone_slot` (Unix `bin/srx.prev` + `libexec/sharbh.prev/`; Windows `replaced_files` `.prev` + `ERROR_SHARING_VIOLATION` retry backoff). Export from `srx-sys` so both `srx` and `srxd` share one module.
7. **`Modify` [crates/srx-sandbox/Cargo.toml](../crates/srx-sandbox/Cargo.toml), [crates/srx-sandbox/src/lib.rs](../crates/srx-sandbox/src/lib.rs), [crates/srx/Cargo.toml](../crates/srx/Cargo.toml), [crates/srx/src/main.rs](../crates/srx/src/main.rs), and [crates/srx/src/update.rs](../crates/srx/src/update.rs)** —
   * Split a minimal `client-fetch` feature off `proxy` in `srx-sandbox` (keeping `argon2`, `rcgen`, `keychain`, and `hyper-util/server` out of `srx`). Enable `client-fetch` on `srx`'s `srx-sandbox` dependency with a one-shot synchronous `tokio` wrapper inside `update.rs`.
   * Change `AgentCommands::Update(update::UpdateArgs)` to accept `#[command(subcommand)] pub subcommand: Option<UpdateSubcommand>` (`Rollback { --install-prefix, --state-dir, --force-below-floor, --json }`).
   * Add `--state-dir`, `--allow-update-egress`, and `--verify-provenance` flags to `UpdateArgs`.
   * Back up `bin/srx` and `libexec/sharbh/` on Unix (and all `replaced_files` on Windows) only when `phase == Committed && boot_healthy == true`.
   * Verify `ReleaseTrustBundle`, `SSHSIG`, cross-envelope equality, and native signatures **before** `staged_srx --version`.
   * Remove `gh release list` and direct `curl`. Route online fetches through [hub_download.rs](../crates/srx-sandbox/src/hub_download.rs). Enforce `MAX_EXTRACTED_TOTAL_BYTES = 512 MiB`, pre-extract zip/tar checks, `ConstantTimeEq` digests, and `O_NOFOLLOW` feed reads.
   * Forbid `--signers` and custom Release Root overrides under `OrgMdm`.
   * Load `OrgMdm` fail closed directly when `srxd` is offline and exclude repo `.srx/config.toml`.
   * Run the transient `N-1` trial monitor (`10–60 s`) after swap, then exit to `0 B` idle RSS.
   * Update offline test fixtures in `offline_update_verifies_sshsig_and_swaps_standalone_atomically` for `ReleaseTrustBundle`.
8. **`Modify` [crates/srxd/src/main.rs](../crates/srxd/src/main.rs)** —
   * Accept optional `--install-prefix` (else infer from `current_exe()`).
   * On normal daemon startup only (exclude `--once-ready-print`, `--version`, `--help`), acquire `srxd.trial.lock` and increment `boot_attempts` when `phase == Trial`.
   * If `boot_attempts >= 3` inside `60 s`, trigger `rollback_standalone_slot` plus 7-table DB journal replay (halt if crossing a `min_allowed_semver` bump), write `CheckpointEvent` receipt (or `pending_audit_receipt` if busy), and exit for `N-1` restart.
   * Inside `serve_daemon`, after `10 s` uptime plus `CMD_PING` and SQLite read/write check, commit `phase = Committed`, `boot_healthy = true`, `boot_attempts = 0`, and advance `min_allowed_semver`. Flush any `pending_audit_receipt`.
9. **`Create` `crates/srx/tests/update_rollback.rs` (new Tier 1 test)** — Test:
   * `ReleaseTrustBundle` accept/reject, `root_chain` `v1 -> v2 -> v3`, and cross-envelope mismatch rejection.
   * Expired online `timestamp` rejection, stale offline warning, and epoch rollback rejection.
   * `N-1` slot retention, guarded promotion, and `srx update rollback`.
   * Transient watchdog rollback after three crashes in `60 s` (and zero increment from `--once-ready-print` or CLI flags).
   * `0600` mode on `.srx-update-state.toml` and `security-rollback-journal.bin`.
   * Survival of all 7 non-rewindable SQLite tables across a simulated DB backup restore.

### Wave C (`v0.2.0` Release Signing Binary + `v0.2.x` Pure-Rust Extraction + `v0.3.0` Deltas)

10. **`Modify` [crates/srx/src/update.rs](../crates/srx/src/update.rs) (`v0.2.0`)** — Add `srx update sign-release` (invoked by `release.yml`, keeping `tools/srx-xtask` zero-dep) to emit `ReleaseTrustBundle.json` using `srx-policy::hub`. Update `scan_artifacts` / `classify_artifact` in [manifests.rs](../tools/srx-xtask/src/package/manifests.rs) so `ReleaseTrustBundle.json` is listed outside `SHA256SUMS` self-cycles.
11. **`v0.2.x` Pure-Rust Archive Extraction (Implemented)** — [crates/srx/src/archive.rs](../crates/srx/src/archive.rs) replaces external `tar` and `unzip` calls in [crates/srx/src/update.rs](../crates/srx/src/update.rs) with pure-Rust `flate2` (`rust_backend`), `zip` (`deflate-flate2`), and `ruzstd` (`MIT`, transitive `twox-hash` `MIT`) for `.tar.gz`, `.tgz`, `.tar.zst`, and `.zip`.
12. **`v0.3.0` `ocpatch-v1` Delta Integration (Implemented)** — [crates/srx-sandbox/src/updater.rs](../crates/srx-sandbox/src/updater.rs) implements `ZstdDeltaDecompressor` (`ruzstd`), `OcpatchFetchMode::OfflineFromDir`, per-binary `OcpatchBundleManifest` (`512 MiB` aggregate cap), and `UpdaterPolicy::from_verified_tuf_keys`. `srx update --from-dir <dir> --delta --yes` applies signed `Identity` and `Zstd` `ocpatch-bundle.json` updates.

### Wave D (`v0.2.0` GA Tag Gate): Mandatory Native Code Signatures

13. **`Modify` [tools/srx-xtask/src/package/mod.rs](../tools/srx-xtask/src/package/mod.rs) and [release.rs](../tools/srx-xtask/src/release.rs)** — Add `--require-signed` to `PackageOpts`, `parse_opts`, and `cargo xtask release dist`. Forward it to `package_single_triple`, `merge_universal`, `assemble_desktop_app_bundle`, and `windows::package_triple`.
14. **`Modify` [tools/srx-xtask/src/package/macos.rs](../tools/srx-xtask/src/package/macos.rs)** — Keep existing `xcrun stapler staple` on `dmg_path`. Add `notarytool` + `stapler` for `Sharbh.app` and `.pkg`, add `spctl --assess --type execute`, and fail closed under `--require-signed` when `APPLE_SIGN_IDENTITY` or `APPLE_NOTARY_PROFILE` is absent.
15. **`Modify` [tools/srx-xtask/src/package/windows.rs](../tools/srx-xtask/src/package/windows.rs)** — Add `signtool sign` on `.msi` (note: desktop builds use [scripts/sharbh.wxs](../scripts/sharbh.wxs); CLI builds use `render_cli_wxs`). Add `signtool verify /pa /all`. Fail closed under `--require-signed` when `SHARBH_PFX_PATH` or `signtool` is absent.
16. **`Modify` [.github/workflows/release.yml](../.github/workflows/release.yml)** — Add `environment: release` and signing secrets to `build-macos`, `build-windows-x64`, and `build-windows-arm64`. Pass `--require-signed` on non-draft `refs/tags/v*` GA tags (allow unsigned `draft: true` rehearsals when secrets are absent). Invoke `srx update sign-release` to attach `ReleaseTrustBundle.json` and `OfflineSigstoreBundle` provenance receipts.

### Verification Commands

* `cargo test -p srx-sys -p srx-proto -p srx-policy -p srx-sandbox -p srx-store -p srxd -p srx --offline`
* `cargo test -p srx --test update_rollback --offline`
* `cargo test --manifest-path tools/srx-xtask/Cargo.toml --offline package`
* `cargo clippy -p srx-sys -p srx-proto -p srx-policy -p srx-sandbox -p srx-store -p srxd -p srx --all-targets --offline -- -D warnings`
* `cargo xtask arch check --strict`
* `cargo xtask validate`
* `cargo xtask docs sync && cargo xtask docs check`
* `cargo xtask research audit-citations`

## Additional Resources

* [crates/srx/src/update.rs](../crates/srx/src/update.rs) — Current `SSHSIG` v1 verifier, `DEFAULT_ALLOWED_SIGNERS`, and standalone swap logic.
* [crates/srx-sandbox/src/hub_download.rs](../crates/srx-sandbox/src/hub_download.rs) — Existing `AirgapLocal`-aware SSRF-pinned HTTPS downloader.
* [crates/srx-sandbox/src/updater.rs](../crates/srx-sandbox/src/updater.rs) — Existing `ocpatch-v1` engine and `UpdaterPolicy`.
* [crates/srx-policy/src/hub.rs](../crates/srx-policy/src/hub.rs) — Existing `DSSE v1 PAE` and `TUF` verifier ([ADR-0014](../adr/0014-platforms.md)).
* [crates/srx-policy/src/sigstore.rs](../crates/srx-policy/src/sigstore.rs) and [quorum.rs](../crates/srx-policy/src/quorum.rs) — Existing `OfflineSigstoreBundle` and `OrgMdmEnvelopeV2` helpers.
* [crates/srx-store/src/kernel_db.rs](../crates/srx-store/src/kernel_db.rs) — Existing `FF-250` backup helpers for OS CoW `.pre-v<N>.bak` files.
* [tools/srx-xtask/src/package/macos.rs](../tools/srx-xtask/src/package/macos.rs) and [windows.rs](../tools/srx-xtask/src/package/windows.rs) — Existing optional native signature hooks.

## Future Improvements

* **Post-quantum release signatures (Implemented):** `ReleasePqcEnvelope` carries optional `ML-DSA-65` and `SLH-DSA-SHAKE-192s` signatures over `TUF` `root` and `targets`. Classical Ed25519 checks run first. `ReleasePqcBudget` caps verification ops (`16`) and CPU cost units (`16`) per [`10.3390/electronics15153250`](https://doi.org/10.3390/electronics15153250). Cedar `inv-update-5-forbid-unverified-pqc` enforces `srx update --require-pqc` against `ReleasePqcTrustAnchor`.
* **Staged fleet rollouts (Implemented):** Signed `RolloutCohortRule` entries live inside `ReleaseTargetMetadata::rollout_cohorts` (`TUF` `targets`), enforced by `inv-update-4-forbid-rollout-held` in `baseline.cedar`, `srx update sign-release --rollout-cohort`, and `srx update --cohort`.

## Research Evidence Base

| Paper | Authors / Year / Title | Relation | Domain | Application in This Design |
| :--- | :--- | :--- | :--- | :--- |
| [`W2967772953`](https://openalex.org/W2967772953) | Torres-Arias et al. (2019), *in-toto: Providing farm-to-table guarantees for bits and bytes* | `adopt` | [security](../research/security.md) | Grounds offline step-layout and attestation verification via `OfflineSigstoreBundle`. |
| [`RFC9162`](https://www.rfc-editor.org/rfc/rfc9162) | Laurie, Messeri, Stradling (2021), *Certificate Transparency Version 2.0* | `adopt` | [security](../research/security.md) | Grounds fail-closed rejection of unsigned artifacts and append-only audit receipts. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | Cutler et al. (2024), *Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization* | `adopt` | [security](../research/security.md) | Grounds `OrgMdm` `forbid`-only `UpdateRelease` policies for channels, mirrors, and floors. |
| [`10.1145/357401.357402`](https://doi.org/10.1145/357401.357402) | Saltzer, Reed, Clark (1984), *End-to-end arguments in system design* | `adopt` | [transport](../research/transport.md) | Grounds end-to-end client signature checks independent of mirror trust. |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | Boucher, Anderson (2021), *Trojan Source: Invisible Vulnerabilities* | `threat` | [editor](../research/editor.md) | Requires BiDi and control-character checks on paths, filenames, mirrors, and `.srx-update-state.toml`. |
| [`10.3390/electronics15153250`](https://doi.org/10.3390/electronics15153250) | Sammo et al. (2026), *Cryptographic DoS Amplification in Hybrid Post-Quantum Deployments* | `counterpoint` | [transport](../research/transport.md) | Bounds CPU budgets for future hybrid post-quantum release signatures before `v0.3.0+`. |

---

*Drafted and refined with EGM*
