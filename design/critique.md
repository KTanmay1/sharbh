# Zero-Config Host Auto-Discovery Consolidated Review Report

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Date:** `2026-12-31`
* **Status:** Resolved in [autodetect.md](./autodetect.md)
* **Standard:** ASD-STE100 Issue 9
* **References:** [Design Index](./README.md) | [Zero-Config Host Auto-Discovery](./autodetect.md) | [Settings Matrix](./settings.md) | [Quota Design](./quota.md) | [ADR-0030](../adr/0030-quota.md) | [Auth Spec](../features/auth.md) | [Defaults Spec](../features/defaults.md) | [Orca Dossier](../dossiers/orca/README.md)

## Review Verdict and Scope

* **Target Document:** [design/autodetect.md](./autodetect.md) (`447` lines total).
* **Semantic Split:** `FeatureRange` covers lines `1..339`; `DetailedRange` covers lines `340..447`.
* **Reviewers Run:** `10` fresh-context Goldfish invocations across Stages 5 through 9 (`egm-zoom-out` Stage 5, `egm-inventive-catalyst` Stage 5, `egm-comprehension` Stage 6, `egm-design` Stage 7, `egm-structural` Stage 7, `egm-style` Stage 7, `egm-zoom-out` Stage 8, `egm-implementation-readiness` Stage 9, `egm-codebase-details` Stage 9, and `egm-style` Stage 9).
* **Verdict:** **Request Changes** — `8` Blockers, `9` Majors, and `5` Nits after deduplication.

The review confirms the core direction (offline probes, zero Keychain prompts, frozen `v1` contracts, and no SQLite migration).
However, the current draft breaks four Cargo crate boundaries, proposes an unusable `srxd`-side Keychain seal path, and omits cross-OS peer-UID code.
Stage 8 narrows `v1` to `6` core crates, `0` new Cargo dependencies, `2` additive opcodes, and zero edits to `srx-sandbox`, `srx-relay`, or `srx-mobile`.

> **Rebase Note (`origin/main` `4ed0debbe`):** The final revision in [autodetect.md](./autodetect.md) shifted `CapFlags::HOST_DISCOVERY_V1` from `1 << 35` to `1 << 52`, opcodes from `0x0360..=0x0361` to `0x0381..=0x0382`, and `srx-kernel.db` from `user_version = 10` to `user_version = 23`. On `origin/main`, `LocalRpcClient::connect_with_caps` and `session_caps()` already exist (`B-04` resolved by reuse), and `design/dogfood.md` is absent.

## Stage 6 Comprehension Paraphrase (Document Alone)

The `egm-comprehension` reviewer read [design/autodetect.md](./autodetect.md) alone with zero external context and returned these summaries.

### What this proposes

This document proposes an offline, zero-config host auto-discovery subsystem across Sharbh's crates (`srx-proto`, `srx-kernel`, `srx-sandbox-sys`, `srx-llm`, `srx-sandbox`, `srxd`, `srx-relay`, `srx`, `srx-tui`, and `srx-ui`).
It detects core host defaults (`PATH`, Git and SSH identity, toolchains, LSP binaries, and redacted HTTP proxy hints) and ambient developer accounts without outbound packets, macOS Keychain prompts, or SQLite schema migrations.
Discovery runs in two phases behind an injectable `HostProbeEnv` trait and `OrgMdm` policy clamps.
Phase 0 runs synchronously (`< 1 ms`, zero subprocesses).
Phase 1 runs asynchronously (`<= 1500 ms`) with an optional login-shell `PATH` fallback, loopback LLM probes with peer-UID checks, and `O_NOFOLLOW` metadata checks for cloud profiles and external CLIs.
Detected defaults populate a read-only `HostDetected` shadow layer strictly below `UserGlobal` (`~/.config/srx/config.toml`) and above `BuiltIn` on `CMD_CONFIG_EXPLAIN`.
Unconfirmed accounts stay in an ephemeral in-memory `ShadowAccountInventory` rather than `srx-kernel.db`.
Only same-UID loopback LLM engines auto-activate under `TrustRing::Local`.
Cloud API keys, cloud profiles, and external CLIs require explicit confirmation (`srx auth activate` and `CMD_HOST_ACCOUNT_PROMOTE`) or `srx wrap`.
Four new RPC opcodes (`0x0360..=0x0363`) sit behind `CapFlags::HOST_DISCOVERY_V1` (`1 << 35`) on `Lane::Quota`, return `403 Forbidden` for `ReadOnlyKiosk` on mutations, and leave frozen `v1` contracts intact.

### How the existing system works, per this document

Sharbh currently requires manual `--provider`, `--label`, and `--keyring-ref` flags on `srx auth login` before turn one.
GUI launches (`srx-ui`) on macOS and Linux receive stripped `PATH` values without Git identity, LSP paths, or proxy awareness until users edit `~/.config/srx/config.toml`.
The daemon (`srxd`) serves frozen `v1` wire contracts (`ConfigLayer` `0..=4`, `CMD_CONFIG_SHOW` `0x0012`, `CMD_AUTH_PROVIDER` `0x0094`, `UsageSummaryResp` `0x006D`, `WorkbenchLayoutV1`, and 8-symbol `srx_mobile.h`).
It stores durable LLM accounts in SQLite (`srx-kernel.db` at `user_version = 10`, table `llm_accounts`) and audit records in `srx-audit.db`.
It defaults to `EgressTier::AirgapLocal` with `allow_paid_spillover = false`.
Provider env-var allowlists currently duplicate across `PROVIDER_ENV_KEYS` (`crates/srx/src/scan.rs`) and `BLOCKED_EXACT` (`crates/srx-sandbox-sys/src/env.rs`).
`LocalEndpointProbe` (`crates/srx-llm/src/probe.rs`) accepts any HTTP 200 JSON with `"status"` on `:8080/health` as `"llama-server"` without a peer-UID check.
Meanwhile, `srx-sandbox-sys` exposes `listener_pid_for_port`, `proc_pidpath`, `current_euid`, and `scrub_child_env`.
`srx-proto::llm` provides non-PII fingerprint and label scrub helpers.
`ByoExecutionTier::ByoOAuthEscrow` (`srx wrap`) handles external CLIs.
`TrustRing::allows_auto_rotation` in `srx-llm` currently permits silent rotation from `Personal` to `OrgZdr`.

## Consolidated Action Items by Priority

### Blockers (`B-01` through `B-08`)

* **`B-01` — Four broken Cargo dependency edges:**
  `srx-sandbox-sys` is an audited leaf crate with zero workspace dependencies and cannot depend on `srx-kernel`.
  `srxd` forbids `srx-llm` linkage (`crates/srxd/Cargo.toml`).
  `srx-llm` does not depend on `srx-sandbox-sys`.
  `srx-kernel` does not depend on `gix-config` (`gix` lives only in `srx-vcs`).
  **Fix:** Keep the canonical env-key table in `srx-kernel` and add a parity test in `srxd` against `srx_sandbox_sys::is_blocked_env_key`.
  Keep a tiny loopback HTTP probe inside `srxd::discovery` (plus `/v1/models` hardening in `srx-llm/src/probe.rs`).
  Replace `gix-config` with a bounded pure-Rust INI reader (`<= 64 KiB`, `include.path` depth `<= 2`) inside `srx-kernel`.
  Add zero new Cargo dependencies.

* **`B-02` — Absent cross-OS peer-UID API and `D5` mismatch:**
  `crates/srx-sandbox-sys/src/memory.rs` is macOS-only, returns a PID instead of a UID, and drops the IP address (`127.0.0.1` vs `::1`).
  `srx-sys` enforces `#![forbid(unsafe_code)]`, so Darwin `libproc` FFI cannot move there.
  `D5` marks unowned listeners `DetectedUnconfirmed`, while `CUJ 1` and Section 3 mark them `RejectedUnowned`.
  **Fix:** Add `listener_uid_for_addr(addr: SocketAddr) -> PortOwnerVerdict` (`SameUid`, `OtherUid`, `Unknown`) in `crates/srx-sandbox-sys/src/memory.rs` (macOS `PROC_PIDTBSDINFO.pbi_uid`; Linux `/proc/net/tcp{,6}` column 7 `uid`; other OS `Unknown`).
  Check ownership after TCP connect and before HTTP GET.
  Align `D5`: `SameUid` activates as `ActiveLocal`, `OtherUid` becomes `RejectedUnowned`, and `Unknown` becomes `DetectedUnconfirmed`.

* **`B-03` — Broken `srxd`-side shell key seal, invalid Keychain URI, and `0x0362`/`session-env` bloat:**
  A `launchd` or `systemd` daemon cannot read env vars exported in a later interactive shell.
  `parse_broker_secret_ref` (`crates/srx-sandbox/src/broker.rs:201-213`) rejects 3-segment `keychain://srx/<provider>/<fp>` and requires 2-segment `keychain://<service>/<account>`.
  **Fix:** Use 2-segment `keychain://srx/<provider>-<fp>`.
  Seal shell keys locally inside `srx auth activate <fp> --ring <ring> [--billing <class>]` (default `BillingClass` from the canonical table).
  Register the opaque handle through current `CMD_AUTH_PROVIDER` (`0x0094`) and `CMD_POOL_ACTION` (`0x032E`).
  Drop `0x0362` and `session-env` (`BrokerSecretRef::HostEnvVar`) from `v1`, which removes all `srx-sandbox` broker and proxy edits.
  Document fail-closed errors when headless Linux lacks Secret Service.

* **`B-04` — `LocalRpcClient` hardcodes `client_caps: 0`:**
  `LocalRpcClient::connect()` (`crates/srx-proto/src/ipc.rs:366-374`) sends `client_caps: 0` and drops `session_caps`, so `CapFlags::HOST_DISCOVERY_V1` negotiation never succeeds.
  **Fix:** Add `connect_with_caps` and `session_caps()` in `crates/srx-proto/src/ipc.rs` and `crates/srx/src/client.rs`.

* **`B-05` — Unspecified wire structs, codec, caps, and `TrustRing` home:**
  Section 2 and Item 2 omit field types, collection caps, wire codec (`serde_json` vs `postcard`), `EffectiveConfigSource` discriminants, and `DaemonEventFrame` payload schema.
  `TrustRing` currently lives only in `srx-llm`, not `srx-proto`.
  **Fix:** Define exact `#![no_std]` (`alloc`) request and response structs, codec, caps, and validated string tags (or a promoted enum) in `crates/srx-proto/src/discovery.rs`.

* **`B-06` — Wrong target paths and missing incremental phases:**
  `DoctorReport` lives in `crates/srx-sandbox/src/types.rs` (not `provider.rs`).
  `ReadOnlyKiosk` HTTP `403` lives in `crates/srx-relay/src/gateway.rs` (not `bridge.rs`).
  `crates/srx-ui/src/state.rs` handles disk persistence only (live shell sits in `shell.rs`).
  `OrgMdm` clamping lives in `crates/srx-kernel/src/config.rs` (not `mdm.rs`).
  `crates/srx/src/diag.rs` owns `DiagBundleV1` while `srx doctor` and `srx config show` live in `crates/srx/src/main.rs`.
  All paths use `../` relative form instead of repo-relative paths, and the 15-item list has zero buildable phases.
  **Fix:** Apply Stage 8 minimal `v1` scope (`srx-sandbox`, `srx-relay`, `srx-mobile` untouched), compose `HostDiscoveryDiagnostics` in `crates/srx/src/main.rs` and `diag.rs`, normalize all paths to repo-relative form, add `crates/srx-sandbox-sys/src/{lib,memory}.rs` and `crates/srx-proto/src/ipc.rs`, and split work into incremental buildable phases.

* **`B-07` — Absent `Risks`, `STRIDE`, `FMEA`, and six Sharbh frameworks:**
  The draft lacks `Risks and Limits` (`feature-spec-standard.md`) and all six strategic frameworks (`AGENTS.md` §3: `SWOT`, `STRIDE`, `Competitive Positioning and TCO`, `JTBD`, `FMEA`, `GTM`).
  **Fix:** Add compact 4-to-6-row tables for all six frameworks (matching [design/quota.md](./quota.md)) before promotion out of `Draft`.

* **`B-08` — `OrgMdm` tighten-only contradiction and broken proxy redaction:**
  `allow_proxy_env = false` cannot receive an opt-in from a tighten-only `OrgMdm` clamp.
  `LinearSecretMatcher` misses arbitrary `http://alice:hunter2@proxy:8080` credentials, and dialing a redacted URL causes HTTP `407`.
  **Fix:** Collapse `[host_discovery]` to 3 tighten-only clamps (`enabled`, `allow_account_probes`, `allow_local_llm_probe` or `allow_shell_path_probe`).
  Strip `userinfo@` via RFC 3986 authority parse (record `credentials_stripped: bool`, with `LinearSecretMatcher` as defense-in-depth).
  Treat detected proxies as read-only shadow hints only; keep actual proxy connections under `[sandbox.network]`.

### Majors (`M-01` through `M-09`)

* **`M-01` — Undeclared states and stale policy values inside `CandidateState`:**
  `DetectedBlockedByAirgap`, `Expired`, and `CachedSessionPresent` do not appear in the 8-variant `CandidateState` enum.
  Mixing dynamic policy verdicts (`BlockedByAirgap`, `BlockedByMdm`) with raw host observations causes stale snapshots after `EgressTier` changes.
  **Fix:** Separate raw observations from query-time policy verdicts, and drop AWS SSO internal cache JSON parsing (`O_NOFOLLOW` `stat` only).

* **`M-02` — Unnecessary wire surface, lock hazards, and remote plumbing:**
  Four opcodes, `srx-relay`, `srx-mobile`, and `DoctorReport` mutations expand `v1` scope without a local day-zero need.
  Holding an `RwLock` write guard across probes violates `clippy::await_holding_lock = "deny"` and can starve `Lane::Quota` (4 permits).
  **Fix:** Collapse `0x0360` and `0x0361` into one RPC (`0x0360` `CMD_HOST_DISCOVERY_STATUS { force_refresh: bool, surface_kind: Option<String> }`), keep `0x0361` `CMD_CONFIG_EXPLAIN`, swap `std::sync::RwLock<Arc<HostDiscoverySnapshot>>` pointers outside probes, return non-blocking refresh responses, and drop `srx-relay` and `srx-mobile` `v1` changes.

* **`M-03` — Tier 1 `$SHELL -l -c` safety, non-POSIX shells, and Phase 1 head-of-line block:**
  Non-POSIX shells (`fish`, `nu`, `tcsh`) break POSIX `printf "$PATH"`.
  Slow login profiles can hang, leak grandchildren, or emit unbounded stdout, and block local LLM activation inside one `Pending -> Ready` gate.
  The stripped-GUI predicate is undefined, and boot-time LSP scans contradict lazy-worker startup.
  **Fix:** Add zero-subprocess Tier 0.5 shim directories (`mise`, `asdf`, `nix`, `volta`, `go`), define the stripped-GUI predicate, restrict Tier 1 to `/etc/shells` POSIX shells with scrubbed loader env vars, `64 KiB` stdout cap, and `terminate_process_group` on `1500 ms` timeout.
  Split Phase 1A (`<= 100 ms` local LLM) from Phase 1B (`<= 1500 ms` GUI shell), and drop eager boot-time LSP scans.

* **`M-04` — Missing `O_NOFOLLOW | O_NONBLOCK` FIFO guards, bounds, and `srx-sys` reuse:**
  `O_NOFOLLOW` alone blocks on FIFOs and skips symlinked parent directories.
  File, depth, and directory caps lack constants, and Windows reparse-point parity (`FILE_FLAG_OPEN_REPARSE_POINT`) is omitted.
  **Fix:** Mandate `O_NOFOLLOW | O_NONBLOCK` with `fstat().is_file()`, ancestor `symlink_metadata`, and explicit caps (`64 KiB`, depth `2`, `128` entries).
  Reuse `srx-sys::libexec`, `srx-sys::fs`, and `crates/srx/src/airgap.rs` `AMBIENT_EGRESS_KEYS` (including lowercase variants and `ALL_PROXY`).

* **`M-05` — Non-`:8080` LLM false positives and port-reuse TOCTOU:**
  Ports `8000`, `1234`, and `30000` in `crates/srx-llm/src/probe.rs` accept empty `{"data": []}` on `/v1/models`.
  Boot-only UID checks leave a port-reuse TOCTOU window if another UID binds the port after boot.
  **Fix:** Require non-empty `data[].id` and `object == "model"` (or `:8080 /health` integer `slots_idle`/`slots_processing` with `/v1/models` fallthrough) on every OpenAI-compatible port.
  Re-check listener UID on new loopback TCP connections, and trigger the `>= 2 s` debounced rescan on `NoActiveEngine` or `ECONNREFUSED`.

* **`M-06` — Unspecified CLI paths, `handle_label` collisions, and `settings.md` precedence split:**
  The draft omits exact metadata file paths for `claude`, `codex`, `gemini`, `gh`, `glab`, and cloud profiles.
  Multi-var providers (`HF_TOKEN`, `HUGGINGFACE_HUB_TOKEN`, `HUGGING_FACE_HUB_TOKEN`) risk `account_fp` and `"default"` label collisions.
  [design/settings.md](./settings.md) puts explicit env overrides (`NO_COLOR`, `EDITOR`, `XDG_*`) above `UserGlobal`, while `HostDetected` sits below `UserGlobal`.
  **Fix:** Add the exact metadata path table, define collision-free `handle_label` schemes (`host-env:<VAR>`, `host-local:<engine>:<port>`, `host-adc:<profile>`, `host-cli:<bin>`), and partition explicit UX env overrides from `HostDetected` shadow defaults.

* **`M-07` — Unlinked author attributions and heading mismatch:**
  All 12 alternatives say `"Rejected by author"` without an issue, discussion, or PR link (`feature-spec-standard.md`).
  `## Key Decisions & Staging for Next Steps` contains zero rollout staging subsections.
  **Fix:** State technical trade-offs directly in active voice without unlinked attribution, and add concise wave staging or rename the heading to `## Key Decisions`.

* **`M-08` — ASD-STE100 Issue 9 prose defects across lines `1..447`:**
  Audit found overlong procedural sentences (`> 20` words, up to `46` words on line `358`), passive voice (`were resolved`, `Rejected by author`, `is stripped`), unexempt `-ing` verb forms (`mapping`, `fingerprinting`, `accepting`, `preserving`, `returning`, `spawning`, `reading`, `existing`, `matching`, `coalescing`, `waiting`, `Renumbering`, `appending`, `mutating`), noun clusters `> 3` words, undeclared verbs (`Surface`, `union`, `Stat`), and an actor-agency error on line `103` (`The proxy URL strips...`).
  **Fix:** Rewrite all flagged sentences during revision and verify with `cargo xtask docs check --warnings`.

* **`M-09` — Incomplete Verification Plan and UI touchpoints:**
  Missing tests for `CMD_CONFIG_EXPLAIN` precedence, local Keychain seal with `0x0094`/`0x032E`, external CLI `O_NOFOLLOW`, zero-IPC shell delta hints, and `LocalRpcClient` cap negotiation.
  No coverage command (`cargo llvm-cov`) or exact `srx-tui`/`srx-ui` component names appear.
  **Fix:** Add the missing test assertions, state the exact `cargo llvm-cov` command, and name the exact `srx-ui` tab (`Providers`), `srx-tui` command, and `DaemonEventFrame` refresh wiring.

### Nits (`N-01` through `N-05`)

* **`N-01` — Split unrelated `TrustRing::allows_auto_rotation` change:** Moving `(Personal, OrgZdr) => true` amends [ADR-0030](../adr/0030-quota.md) outside `autodetect` scope. Defer it to a separate PR.
* **`N-02` — Add Glossary and process topology note:** Expand Sharbh acronyms (`ADE`, `ADC`, `STS`, `BYO`, `ZDR`, `MDM`, `LSP`, `EUID`, `PII`, `PTC`, `ACP`, `N-4`) and state why `srxd` forbids `rustls` and `iroh`.
* **`N-03` — Clarify `BLOCKED_EXACT` scope:** `crates/srx-sandbox-sys/src/env.rs` holds `88` keys (including `LD_PRELOAD` and DB URLs), not just LLM provider keys.
* **`N-04` — Link hygiene and formatting:** Link `design/dogfood.md` (absent on `origin/main`), [design/workbench.md](./workbench.md), [design/assurance.md](./assurance.md), and `specs/{proto,kernel,sandbox,surfaces}.md`. Remove the orphaned `---` (line `237`), replace `&` with `and`, sync the Mermaid diagram to 2 opcodes, and comment reserved `CapFlags` bits `32..=34`.
* **`N-05` — Controlled-vocabulary polish:** Replace `dial` with `connect to`, `dicts` with `maps`, `popups` with `prompts`, and `Host A hosts` with `Host A runs`.

## Stage 8 Minimal `v1` Boundary

| Crate | `v1` Scope | New Cargo Deps |
| :--- | :--- | :--- |
| `srx-proto` | `CapFlags::HOST_DISCOVERY_V1` (`1 << 35`), **2 opcodes** (`0x0360` `CMD_HOST_DISCOVERY_STATUS { force_refresh: bool }`, `0x0361` `CMD_CONFIG_EXPLAIN`), `EffectiveConfigSource`, `LocalRpcClient::connect_with_caps`, exact DTOs. | `0` |
| `srx-sandbox-sys` | Add `listener_uid_for_addr` in `memory.rs` (macOS `PROC_PIDTBSDINFO`, Linux `/proc/net/tcp{,6}` col 7 `uid`, other OS `Unknown`). | `0` |
| `srx-kernel` | Canonical provider env-key table (with default `BillingClass`), 3-knob `[host_discovery]` MDM clamp in `config.rs`, `HostProbeEnv`, bounded INI reader for `~/.gitconfig`, RFC 3986 proxy stripper, Tier 0/0.5/1 POSIX `PATH` builder, ephemeral `ShadowAccountInventory`. | `0` |
| `srx-llm` | Harden `probe.rs` across all OpenAI-compatible ports (non-empty `data[].id` + `object == "model"`, drop bare `/health` `"status"`). | `0` |
| `srxd` | Phase 0 sync (`< 1 ms`), Phase 1A (`<= 100 ms` local LLM with post-connect UID check), Phase 1B (`<= 1500 ms` POSIX GUI `PATH`), `std::sync::RwLock<Arc<HostDiscoverySnapshot>>`, `Lane::Quota`, parity test against `is_blocked_env_key`. | `0` |
| `srx` (`srx-tui`, `srx-ui`) | Reuse `srx-kernel` env table in `scan.rs`, local Keychain seal (`keychain://srx/<provider>-<fp>`) in `srx auth activate` plus `0x0094`/`0x032E`, compose `HostDiscoveryDiagnostics` in `main.rs`/`diag.rs`, two-section views and shell-delta hint. | `0` |

**Untouched in `v1`:** `srx-sandbox`, `srx-relay`, `srx-mobile`, `srx-vcs`, `srx-store` (`user_version = 10`), `ConfigLayer` (`0..=4`), `0x0012`, `0x006D`, `0x0094`, and `srx_mobile.h`.

## Traceability Matrix

| ID | Priority | Source Reviewers | Target Lines in `autodetect.md` |
| :--- | :--- | :--- | :--- |
| `B-01` | Blocker | `S5 Zoom Out`, `S5 Inventive`, `S6 Comp`, `S7 Design`, `S8 Zoom Out`, `S9 Impl`, `S9 Codebase` | `131-141`, `175`, `185-199`, `350-372`, `383-392` |
| `B-02` | Blocker | `S5 Zoom Out`, `S6 Comp`, `S7 Design`, `S7 Struct`, `S7 Style`, `S8 Zoom Out`, `S9 Impl`, `S9 Codebase` | `31-35`, `70-77`, `185-188`, `336`, `368-376` |
| `B-03` | Blocker | `S5 Zoom Out`, `S5 Inventive`, `S6 Comp`, `S7 Design`, `S8 Zoom Out`, `S9 Impl`, `S9 Codebase` | `79-86`, `156`, `207-212`, `231-233`, `334`, `375-405` |
| `B-04` | Blocker | `S9 Codebase` | `403-419` |
| `B-05` | Blocker | `S9 Impl`, `S9 Codebase` | `143-165`, `344-355`, `387-399` |
| `B-06` | Blocker | `S5 Zoom Out`, `S8 Zoom Out`, `S9 Impl`, `S9 Codebase` | `340-414` |
| `B-07` | Blocker | `S5 Zoom Out`, `S7 Design`, `S7 Struct`, `S8 Zoom Out` | `1-339` |
| `B-08` | Blocker | `S5 Inventive`, `S6 Comp`, `S7 Design`, `S8 Zoom Out`, `S9 Codebase` | `104`, `178-180`, `212-225`, `298`, `334`, `358`, `378` |
| `M-01` | Major | `S5 Zoom Out`, `S6 Comp`, `S7 Design`, `S7 Struct`, `S8 Zoom Out` | `43-45`, `104`, `178-190`, `203`, `346` |
| `M-02` | Major | `S5 Zoom Out`, `S7 Design`, `S8 Zoom Out`, `S9 Codebase` | `108-112`, `143-165`, `383-398` |
| `M-03` | Major | `S5 Zoom Out`, `S5 Inventive`, `S6 Comp`, `S7 Design`, `S8 Zoom Out` | `40`, `96-102`, `181-184`, `277-288`, `335`, `354` |
| `M-04` | Major | `S5 Zoom Out`, `S7 Design`, `S8 Zoom Out`, `S9 Codebase` | `88`, `173-193`, `354-362`, `405-407` |
| `M-05` | Major | `S5 Inventive`, `S7 Design`, `S8 Zoom Out`, `S9 Impl` | `31`, `70-77`, `185-188`, `368-372` |
| `M-06` | Major | `S5 Zoom Out`, `S6 Comp`, `S7 Design`, `S8 Zoom Out`, `S9 Impl` | `88-95`, `180-193`, `242-245`, `354` |
| `M-07` | Major | `S7 Struct`, `S7 Design`, `S7 Style` | `64`, `240-313`, `329-338` |
| `M-08` | Major | `S7 Style`, `S7 Struct`, `S9 Style` | `1-447` |
| `M-09` | Major | `S9 Impl`, `S9 Codebase` | `408-438` |
| `N-01` | Nit | `S6 Comp`, `S7 Design`, `S8 Zoom Out`, `S9 Impl` | `206`, `375-376` |
| `N-02` | Nit | `S6 Comp`, `S7 Struct`, `S8 Zoom Out` | `10-23`, `58`, `138-162`, `437` |
| `N-03` | Nit | `S7 Design`, `S9 Codebase` | `199-200`, `365-366` |
| `N-04` | Nit | `S6 Comp`, `S7 Struct`, `S9 Impl`, `S9 Codebase` | `8`, `116-129`, `145-148`, `237-239`, `268-269`, `316-329`, `344-421` |
| `N-05` | Nit | `S7 Style`, `S9 Style` | `20`, `71-73`, `161`, `192`, `234`, `281`, `379-381` |

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Report |
| :--- | :--- | :--- | :--- |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | *Cedar* grounds the review findings on `OrgMdm` clamps, `ReadOnlyKiosk`, and fail-closed defaults. |
| [`2611.40089v1`](https://arxiv.org/abs/2611.40089v1) | `counterpoint` | [editor](../research/editor.md) | Explicit state separation (`ObservedState` vs. `PolicyVerdict`) grounds `M-01`. |
