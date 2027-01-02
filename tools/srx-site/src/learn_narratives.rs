//! Declarative engineering narratives and verified references for all 46 Sharbh games.

use crate::error::SiteError;
use crate::markdown::html_escape;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameKind {
    Flagship,
    Arcade,
}

#[derive(Debug, Clone, Copy)]
pub struct GameNarrativeRecord {
    pub slug: &'static str,
    pub kind: GameKind,
    pub domain_title: &'static str,
    pub subsystem: &'static str,
    pub summary: &'static str,
    pub principle_id: &'static str,
    pub principle_ref: &'static str,
    pub spec_ref: &'static str,
    pub adr_ref: &'static str,
    pub crate_anchor: &'static str,
    pub research_domain: &'static str,
    pub paper_doi: &'static str,
    pub paper_label: &'static str,
    pub mechanic_map: [(&'static str, &'static str); 3],
    pub studio_cta_href: &'static str,
    pub studio_cta_label: &'static str,
    pub cli_proof_cmd: &'static str,
}

macro_rules! rec {
    (
        $slug:literal, $kind:ident, $title:literal, $sub:literal, $sum:literal,
        $pid:literal, $pref:literal, $sref:literal, $aref:literal, $canchor:literal,
        $rdom:literal, $doi:literal, $plbl:literal,
        [($m1:literal, $i1:literal), ($m2:literal, $i2:literal), ($m3:literal, $i3:literal)],
        $chref:literal, $clbl:literal, $cmd:literal $(,)?
    ) => {
        GameNarrativeRecord {
            slug: $slug,
            kind: GameKind::$kind,
            domain_title: $title,
            subsystem: $sub,
            summary: $sum,
            principle_id: $pid,
            principle_ref: $pref,
            spec_ref: $sref,
            adr_ref: $aref,
            crate_anchor: $canchor,
            research_domain: $rdom,
            paper_doi: $doi,
            paper_label: $plbl,
            mechanic_map: [($m1, $i1), ($m2, $i2), ($m3, $i3)],
            studio_cta_href: $chref,
            studio_cta_label: $clbl,
            cli_proof_cmd: $cmd,
        }
    };
}

pub const EXPECTED_FLAGSHIP_COUNT: usize = 47;
pub const EXPECTED_ARCADE_COUNT: usize = 6;

pub const GAME_NARRATIVES: &[GameNarrativeRecord] = &[
    // 6 Arcade scenario drills (live pure-CSS + scoped WebGL2)
    rec!(
        "cedar",
        Arcade,
        "Cedar Policy Firewall",
        "Containment and Policy",
        "Models deny-over-advice-over-permit evaluation on untrusted agent actions.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0007-sandbox.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.1145/3649835",
        "Cedar (2024)",
        [
            ("Forbid gate", "forbid always overrides permit"),
            ("Approval gate", "@advice forces human consent"),
            ("Permit lane", "Scoped action passes clean")
        ],
        "/learn/studio/",
        "Test live policy in Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "undo",
        Arcade,
        "CAS Snapshot Rewind",
        "Worktree and Provenance",
        "Demonstrates content-addressed rollback across file edits, git trees, and receipts.",
        "P-05",
        "principles/provenance.md",
        "specs/kernel.md",
        "adr/0016-blobs.md",
        "crates/srx-store/src/lib.rs",
        "crdt",
        "10.1145/3382734.3405749",
        "Undoable CRDTs (2020)",
        [
            ("Checkpoint marker", "Immutable BLAKE3 blob hash"),
            ("Rewind action", "Atomic tree restore"),
            ("Audit chain", "Signed revert receipt")
        ],
        "/learn/studio/",
        "Inspect proofs in Proof Studio",
        "srx undo --dry-run"
    ),
    rec!(
        "tokens",
        Arcade,
        "Six-Stage Token Compressor",
        "Agent Runtime and Budgets",
        "Visualizes prefix caching, PTY filtering, AST compaction, and lossless CAS pointers.",
        "P-10",
        "principles/tokens.md",
        "specs/agent.md",
        "adr/0029-ptc.md",
        "crates/srx-agent/src/lib.rs",
        "agents",
        "10.48550/arxiv.2310.06770",
        "SWE-bench (2024)",
        [
            ("Stage crush", "Drop duplicate log lines"),
            ("CAS pointer", "Fetch full span on demand"),
            ("Budget bar", "Stay inside turn limit")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx stats"
    ),
    rec!(
        "lattice",
        Arcade,
        "Trishula Control Lattice",
        "Containment and Policy",
        "Balances autonomy, egress scope, and review rigor across the three control axes.",
        "P-03",
        "principles/consent.md",
        "specs/kernel.md",
        "adr/0017-airgap.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.1109/proc.1975.9939",
        "Saltzer and Schroeder (1975)",
        [
            ("Tighten switch", "Monotonic OrgMdm clamp"),
            ("Airgap lock", "Zero outbound sockets"),
            ("Approval pause", "Human gate before write")
        ],
        "/learn/studio/",
        "Test OrgMdm lock in Proof Studio",
        "srx policy check"
    ),
    rec!(
        "swarm",
        Arcade,
        "Swarm Refinery Gate",
        "Orchestration and Review",
        "Models parallel isolated worktrees merging only after verification and cold review.",
        "P-09",
        "principles/orchestration.md",
        "specs/surfaces.md",
        "adr/0044-multica.md",
        "crates/srx-vcs/src/lib.rs",
        "orchestration",
        "10.48550/arxiv.2412.21139",
        "SWE-Gym (2024)",
        [
            ("Lane split", "One worktree per worker"),
            ("Verify gate", "Reject failing diffs"),
            ("Refinery merge", "Single signed batch")
        ],
        "/learn/studio/",
        "Explore Proof Studio",
        "srx verify"
    ),
    rec!(
        "voice",
        Arcade,
        "Voice Consent Guard",
        "Voice and Accessibility",
        "Models full-duplex speech commands gated behind explicit destructive-action dwell.",
        "P-14",
        "principles/ergonomics.md",
        "specs/surfaces.md",
        "adr/0025-identity.md",
        "crates/srx-voice/src/lib.rs",
        "voice",
        "10.1109/asru65441.2025.11433838",
        "Full-Duplex-Bench (2025)",
        [
            ("Noise filter", "VAD rejects background speech"),
            ("Dwell guard", "Confirm destructive verbs"),
            ("Transcript seal", "Log approved intent")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx voice status"
    ),
    // 40 Flagship 3D WebGL2 concept trainers (metro..lift)
    rec!(
        "metro",
        Flagship,
        "Airlock Lane Runner",
        "Containment and Policy",
        "Maps fast lane selection to fail-closed sandbox routing across untrusted tool inputs.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0007-sandbox.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.48550/arxiv.2512.01295",
        "Agentic Security (2025)",
        [
            ("Lane switch", "Isolate untrusted request path"),
            ("Barrier block", "Deny unapproved syscall"),
            ("Shield pickup", "Enforce signed allowlist")
        ],
        "/learn/studio/",
        "Test live policy in Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "vault",
        Flagship,
        "Cedar Rule Vault",
        "Containment and Policy",
        "Matches containment seals to clear tainted policy states without weakening invariants.",
        "P-02",
        "principles/confinement.md",
        "specs/kernel.md",
        "adr/0027-vaults.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.1145/3649835",
        "Cedar (2024)",
        [
            ("Seal match", "Satisfy forbid-free rule set"),
            ("Taint blocker", "Quarantine unverified input"),
            ("Chain clear", "Atomic vault commit")
        ],
        "/learn/studio/",
        "Test Vault rules in Proof Studio",
        "srx policy check"
    ),
    rec!(
        "breaker",
        Flagship,
        "Verify Fence Breaker",
        "Verification and Fuzzing",
        "Breaks through staged validation gates where each check rejects malformed artifacts.",
        "P-04",
        "principles/determinism.md",
        "specs/verify.md",
        "adr/0026-tdd.md",
        "crates/srx-verify/src/lib.rs",
        "fuzzing",
        "10.1145/351240.351266",
        "QuickCheck (2000)",
        [
            ("Brick layer", "Staged CI lint and test gates"),
            ("Laser bolt", "Targeted property check"),
            ("Security gate", "Fail closed on digest drift")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify"
    ),
    rec!(
        "bastion",
        Flagship,
        "Zero-Trust Tower Guard",
        "Containment and Policy",
        "Defends core repository assets with layered proxy, sandbox, and Cedar EMP checks.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0008-microvm.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Prism spire", "Capability proxy endpoint"),
            ("EMP pulse", "Revoke compromised lease"),
            ("Wave escalation", "Defense-in-depth layering")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify drill"
    ),
    rec!(
        "pinball",
        Flagship,
        "Prompt Budget Pinball",
        "Agent Runtime and Budgets",
        "Keeps active context bouncing inside strict token ceilings while scrubbing leaked secrets.",
        "P-10",
        "principles/tokens.md",
        "specs/agent.md",
        "adr/0030-quota.md",
        "crates/srx-agent/src/lib.rs",
        "agents",
        "10.48550/arxiv.2310.06770",
        "SWE-bench (2024)",
        [
            ("Bumper bounce", "Scrub secret before retry"),
            ("Lock multiball", "Parallel bounded worker turns"),
            ("Drain wall", "Hard stop at token cap")
        ],
        "/learn/studio/",
        "Inspect Proof Studio",
        "srx stats"
    ),
    rec!(
        "drift",
        Flagship,
        "Quota Drain Racer",
        "Agent Runtime and Budgets",
        "Models smooth provider failover and cooldown hysteresis across rate-limited pools.",
        "P-07",
        "principles/frugality.md",
        "specs/agent.md",
        "adr/0030-quota.md",
        "crates/srx-llm/src/lib.rs",
        "agents",
        "10.48550/arxiv.2412.21139",
        "SWE-Gym (2024)",
        [
            ("Apex gate", "Switch pool before 429 stall"),
            ("Nitro burst", "Use cached prefix fast path"),
            ("Drift recovery", "Respect cooldown window")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx stats"
    ),
    rec!(
        "vanguard",
        Flagship,
        "Relay Stream Interceptor",
        "Transport and Air-Gap",
        "Defends encrypted relay channels from symlink escapes and oversized slice requests.",
        "P-08",
        "principles/offline.md",
        "specs/proto.md",
        "adr/0006-transport.md",
        "crates/srx-relay/src/lib.rs",
        "transport",
        "10.17487/RFC9000",
        "QUIC RFC 9000",
        [
            ("Rail corridor", "Bounded framed RPC stream"),
            ("Core breach", "Reject invalid path slice"),
            ("Aegis shield", "Verify MLS/Noise handshake")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx relay status"
    ),
    rec!(
        "green",
        Flagship,
        "Signed Commit Golf",
        "Worktree and Provenance",
        "Rewards exact, minimal, SSH-signed commits that land inside DCO and check gates.",
        "P-05",
        "principles/provenance.md",
        "specs/verify.md",
        "adr/0025-identity.md",
        "crates/srx-vcs/src/lib.rs",
        "verification",
        "10.1145/3371109",
        "Stacked Borrows (2020)",
        [
            ("Par target", "Small atomic change batch"),
            ("Sweeper gate", "Block missing DCO trailer"),
            ("Boost strip", "Fast pre-commit rust checks")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "git log -1 --show-signature"
    ),
    rec!(
        "billiards",
        Flagship,
        "Unicode Spoof Precision",
        "Editor and Terminal",
        "Highlights exact character-level alignment to catch invisible bidi and confusable scalars.",
        "P-15",
        "principles/legibility.md",
        "specs/pty.md",
        "adr/0005-vt.md",
        "crates/srx-lint/src/lib.rs",
        "editor",
        "10.1002/spe.4380251203",
        "Ropes (1995)",
        [
            ("Laser sight", "Inspect exact Unicode scalar"),
            ("Bank shot", "Reject Trojan Source bidi"),
            ("Pot bonus", "Preserve valid ASCII/UTF-8")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx lint"
    ),
    rec!(
        "bowling",
        Flagship,
        "Airgap Route Bowling",
        "Transport and Air-Gap",
        "Knocks out unsafe egress assumptions so AirgapLocal routes stay offline by default.",
        "P-08",
        "principles/offline.md",
        "specs/sandbox.md",
        "adr/0017-airgap.md",
        "crates/srx-sandbox/src/lib.rs",
        "transport",
        "10.17487/RFC9114",
        "HTTP/3 RFC 9114",
        [
            ("Pin lane", "Loopback-only proxy route"),
            ("Strike clear", "Drop unallowlisted DNS host"),
            ("Gutter guard", "Fail closed on egress leak")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify drill"
    ),
    rec!(
        "hockey",
        Flagship,
        "WASI Boundary Rink",
        "Containment and Policy",
        "Blocks malformed plugin arguments at the host-guest boundary before execution.",
        "P-02",
        "principles/confinement.md",
        "specs/compute.md",
        "adr/0015-plugin.md",
        "crates/srx-wasm/src/lib.rs",
        "security",
        "10.48550/arxiv.2605.18991",
        "Systems Agent Security (2026)",
        [
            ("Goal crease", "Host capability gate"),
            ("Puck deflect", "Reject bad WASI argv"),
            ("Dash burst", "Bounded guest fuel quota")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "stack",
        Flagship,
        "Worktree Compaction",
        "Worktree and Provenance",
        "Compacts parallel worktree edits into clean, verified layers pinned by integrity hashes.",
        "P-05",
        "principles/provenance.md",
        "specs/kernel.md",
        "adr/0002-crdt.md",
        "crates/srx-vcs/src/lib.rs",
        "crdt",
        "10.1145/3359591.3359737",
        "Local-First Software (2019)",
        [
            ("Row drop", "Compact verified diff stack"),
            ("Ghost piece", "Preview rebase conflict"),
            ("Lock purge", "Verify SRI pin on output")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "maze",
        Flagship,
        "Bounded Path Graph",
        "Agent Runtime and Budgets",
        "Traverses repository dependency graphs within strict depth and entry caps.",
        "P-07",
        "principles/frugality.md",
        "specs/kernel.md",
        "adr/0003-search.md",
        "crates/srx-index/src/lib.rs",
        "memory",
        "10.1145/1571941.1572114",
        "Reciprocal Rank Fusion (2009)",
        [
            ("Maze walls", "Exclude symlink escape cycles"),
            ("Power core", "RRF ranked symbol match"),
            ("Pulse wave", "Cap walk entry count")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx index status"
    ),
    rec!(
        "cycle",
        Flagship,
        "Lease Trail Limiter",
        "Agent Runtime and Budgets",
        "Caps ribbon growth to model bounded memory and history buffers across active sessions.",
        "P-07",
        "principles/frugality.md",
        "specs/kernel.md",
        "adr/0034-rings.md",
        "crates/srx-kernel/src/lib.rs",
        "editor",
        "10.1145/3359061.3361085",
        "Incremental GLR (2019)",
        [
            ("Trail length", "Hard ring-buffer cap"),
            ("Rival trail", "No shared mutable state"),
            ("Jump clear", "Drop oldest frame cleanly")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "roll",
        Flagship,
        "Clamp Vector Sky-Run",
        "Editor and Terminal",
        "Keeps velocity and input vectors finite and clamped to model safe numeric boundaries.",
        "P-04",
        "principles/determinism.md",
        "specs/verify.md",
        "adr/0024-fix.md",
        "crates/srx-kit/src/lib.rs",
        "verification",
        "10.1145/3735592",
        "Tree Borrows (2025)",
        [
            ("Edge rail", "Clamp NaN and overflow"),
            ("Moving bridge", "Checked state transition"),
            ("Magnet gem", "Collect deterministic metric")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "cross",
        Flagship,
        "Lane Stasis Crossing",
        "Transport and Air-Gap",
        "Crosses busy IPC and tool lanes using explicit lease windows and timeout guards.",
        "P-07",
        "principles/frugality.md",
        "specs/proto.md",
        "adr/0035-protocols.md",
        "crates/srx-proto/src/lib.rs",
        "transport",
        "10.1145/3098822.3098842",
        "QUIC Design (2017)",
        [
            ("Traffic gap", "Bounded RPC timeout window"),
            ("River raft", "Ordered lane frame handoff"),
            ("Freeze skill", "Pause on human consent")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "tank",
        Flagship,
        "Ricochet Retry Cap",
        "Verification and Fuzzing",
        "Caps shell bounce count and TTL to mirror bounded retry and circuit-breaker rules.",
        "P-04",
        "principles/determinism.md",
        "specs/verify.md",
        "adr/0028-testing.md",
        "crates/srx-verify/src/lib.rs",
        "fuzzing",
        "10.1145/3360607",
        "Coverage-Guided PBT (2019)",
        [
            ("Bounce limit", "Hard retry ceiling"),
            ("Cover block", "Idempotency key check"),
            ("TTL expire", "Reap stale background task")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "hop",
        Flagship,
        "Coordinate Bounds Hop",
        "Editor and Terminal",
        "Validates sparse grid coordinates before indexing to prevent out-of-bounds panics.",
        "P-01",
        "principles/cleanroom.md",
        "specs/surfaces.md",
        "adr/0004-buffer.md",
        "crates/srx-editor/src/lib.rs",
        "editor",
        "10.1145/3380787.3393680",
        "Chronofold (2020)",
        [
            ("Tile flip", "Verify row and column bounds"),
            ("Warp disc", "Safe clamped cursor jump"),
            ("Freeze orb", "Atomic buffer snapshot")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "invade",
        Flagship,
        "Formation Rate Guard",
        "Containment and Policy",
        "Reverses burst traffic at deck edges to illustrate ingress throttling and backpressure.",
        "P-02",
        "principles/confinement.md",
        "specs/proto.md",
        "adr/0046-ingress.md",
        "crates/srx-bots/src/lib.rs",
        "security",
        "10.1109/proc.1975.9939",
        "Saltzer and Schroeder (1975)",
        [
            ("Bunker wall", "Per-grant ingress budget"),
            ("Descent step", "Bounded queue depth"),
            ("Aegis wave", "Drop unauthenticated burst")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx policy check"
    ),
    rec!(
        "bomber",
        Flagship,
        "Blast Ray Containment",
        "Containment and Policy",
        "Stops blast rays at solid crates to model blast-radius isolation across workspaces.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0007-sandbox.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Pillar stop", "Filesystem bind boundary"),
            ("Chain blast", "No cross-worktree bleed"),
            ("Fuse timer", "Fail-closed timeout")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify drill"
    ),
    rec!(
        "meteor",
        Flagship,
        "Toroidal Bounds Field",
        "Verification and Fuzzing",
        "Wraps coordinates symmetrically to demonstrate invariant-preserving property tests.",
        "P-04",
        "principles/determinism.md",
        "specs/verify.md",
        "adr/0026-tdd.md",
        "crates/srx-verify/src/lib.rs",
        "fuzzing",
        "10.1145/3597503.3639121",
        "Fuzz4All (2024)",
        [
            ("Split tiers", "Shrink failing input case"),
            ("Screen wrap", "Total checked modulo"),
            ("Pulse clear", "Deterministic seed replay")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "missile",
        Flagship,
        "Exfil Shield Grid",
        "Containment and Policy",
        "Intercepts multi-vector prompt exfiltration before payloads leave protected cities.",
        "P-03",
        "principles/consent.md",
        "specs/sandbox.md",
        "adr/0017-airgap.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.48550/arxiv.2512.01295",
        "Agentic Security (2025)",
        [
            ("Geodesic city", "Secret-bearing local store"),
            ("MIRV split", "Multi-step injection chain"),
            ("Dome shield", "Block outbound exfil")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify drill"
    ),
    rec!(
        "lander",
        Flagship,
        "Token Descent Control",
        "Agent Runtime and Budgets",
        "Balances thrust and finite fuel to mirror latency, cost, and turn-budget landings.",
        "P-07",
        "principles/frugality.md",
        "specs/agent.md",
        "adr/0045-attention.md",
        "crates/srx-agent/src/lib.rs",
        "editor",
        "10.1145/1476589.1476628",
        "Miller Response Times (1968)",
        [
            ("Finite fuel", "Hard session cost ceiling"),
            ("Safe pad", "Verified completion gate"),
            ("Hover burn", "Bounded retry reserve")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx stats"
    ),
    rec!(
        "viper",
        Flagship,
        "Injection Chain Sweep",
        "Containment and Policy",
        "Splits and clears growing prompt-injection chains before they reach tool execution.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0032-codemode.md",
        "crates/srx-mcp/src/lib.rs",
        "security",
        "10.48550/arxiv.2605.18991",
        "Systems Agent Security (2026)",
        [
            ("Chain split", "Taint follows derived spans"),
            ("Crystal block", "Sanitize MCP schema input"),
            ("Sweep action", "Drop tainted exec call")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify drill"
    ),
    rec!(
        "vortex",
        Flagship,
        "Tunnel Mux Guard",
        "Transport and Air-Gap",
        "Tracks 12 concurrent web lanes to mirror multiplexed QUIC stream isolation.",
        "P-08",
        "principles/offline.md",
        "specs/proto.md",
        "adr/0006-transport.md",
        "crates/srx-proto/src/lib.rs",
        "transport",
        "10.17487/RFC9420",
        "MLS RFC 9420",
        [
            ("12 web lanes", "Independent stream flow"),
            ("Rim orbit", "Head-of-line isolation"),
            ("Zapper pulse", "Abort runaway stream")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "dig",
        Flagship,
        "Strata Index Search",
        "Agent Runtime and Budgets",
        "Carves search strata efficiently to model bounded AST and FTS5 code retrieval.",
        "P-10",
        "principles/tokens.md",
        "specs/kernel.md",
        "adr/0003-search.md",
        "crates/srx-index/src/lib.rs",
        "memory",
        "10.48550/arxiv.2501.13956",
        "Zep Memory (2025)",
        [
            ("Layer carve", "Incremental AST indexing"),
            ("Boulder drop", "Prune stale index entries"),
            ("Seismic pulse", "Rank top spans fast")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx index status"
    ),
    rec!(
        "defend",
        Flagship,
        "Horizon Context Guard",
        "CRDT and Collaboration",
        "Scans the full minimap while rescuing isolated threads across distributed peers.",
        "P-09",
        "principles/orchestration.md",
        "specs/collab.md",
        "adr/0022-mesh.md",
        "crates/srx-collab/src/lib.rs",
        "crdt",
        "10.1145/3517209.3524041",
        "Merge or Fork (2022)",
        [
            ("Radar map", "Live peer presence summary"),
            ("Rescue carry", "Preserve unsynced thread"),
            ("Smart bomb", "Drop rogue relay frame")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "joust",
        Flagship,
        "Precedence Duel Arena",
        "Containment and Policy",
        "Resolves higher-altitude conflicts to model policy precedence and privilege rules.",
        "P-03",
        "principles/consent.md",
        "specs/kernel.md",
        "adr/0040-convergence.md",
        "crates/srx-policy/src/lib.rs",
        "security",
        "10.1145/3649835",
        "Cedar (2024)",
        [
            ("Height edge", "Hard boundary beats style"),
            ("Egg hatch", "Resolve pending approval"),
            ("Lance win", "Forbid wins tie")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx policy check"
    ),
    rec!(
        "climb",
        Flagship,
        "Escalation Ladder Check",
        "Worktree and Provenance",
        "Climbs sloped decks safely to model staged promotion from scratch to verified release.",
        "P-05",
        "principles/provenance.md",
        "specs/verify.md",
        "adr/0043-updater.md",
        "crates/srx-agent/src/lib.rs",
        "verification",
        "10.1007/978-3-030-99524-9_24",
        "cvc5 (2022)",
        [
            ("Slope height", "Monotonic check rigor"),
            ("Barrel dodge", "Block unverified promotion"),
            ("Hammer gate", "Cut signed release tag")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "blitz",
        Flagship,
        "Concurrency Rescue",
        "Orchestration and Review",
        "Coordinates multi-agent rescue chains while preventing knockback state races.",
        "P-09",
        "principles/orchestration.md",
        "specs/collab.md",
        "adr/0044-multica.md",
        "crates/srx-collab/src/lib.rs",
        "orchestration",
        "10.48550/arxiv.2412.21139",
        "SWE-Gym (2024)",
        [
            ("Ally chain", "Ordered handoff receipt"),
            ("Pylon hazard", "Fence conflicting writer"),
            ("Nova reset", "Clean batch recovery")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "slice",
        Flagship,
        "Coverage Flood Claim",
        "Verification and Fuzzing",
        "Claims verified territory using flood-fill to visualize branch and mutation coverage.",
        "P-06",
        "principles/empiricism.md",
        "specs/verify.md",
        "adr/0023-benchmarks.md",
        "crates/srx-verify/src/lib.rs",
        "fuzzing",
        "10.1145/3360607",
        "Coverage-Guided PBT (2019)",
        [
            ("Claim polygon", "Verified behavioral path"),
            ("Qix hazard", "Uncovered edge panic"),
            ("Slow draw", "High-rigor proof run")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "burst",
        Flagship,
        "Cluster Grammar Match",
        "Agent Runtime and Budgets",
        "Aligns bank shots on hex grids to model constrained token and grammar matching.",
        "P-13",
        "principles/inference.md",
        "specs/compute.md",
        "adr/0011-inference.md",
        "crates/srx-llm/src/lib.rs",
        "decoding",
        "10.1145/3786335.3813124",
        "XGrammar-2 (2025)",
        [
            ("Aim guide", "Schema token mask"),
            ("Cluster drop", "Prune invalid branch"),
            ("Prism wild", "Fallback grammar token")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx stats"
    ),
    rec!(
        "dash",
        Flagship,
        "Deterministic Cavern Dig",
        "Worktree and Provenance",
        "Steps boulder gravity cleanly to model deterministic state transitions on disk.",
        "P-04",
        "principles/determinism.md",
        "specs/kernel.md",
        "adr/0041-schema.md",
        "crates/srx-store/src/lib.rs",
        "crdt",
        "10.1145/3689031.3696076",
        "Eg-walker (2025)",
        [
            ("Gravity step", "Pure deterministic reducer"),
            ("Gem quota", "All migrations verified"),
            ("Anchor lock", "No partial write crash")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "slide",
        Flagship,
        "Block Alignment Slider",
        "Editor and Terminal",
        "Slides blocks to crisp stops to mirror terminal cell alignment and reflow invariants.",
        "P-12",
        "principles/toolkit.md",
        "specs/pty.md",
        "adr/0005-vt.md",
        "crates/srx-pty/src/lib.rs",
        "terminal",
        "10.48550/arxiv.2601.11868",
        "Terminal-Bench (2026)",
        [
            ("Wall stop", "Snap cell grid cleanly"),
            ("Triad bonus", "Preserve ANSI sequence"),
            ("Quake reset", "Safe terminal resize")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "vial",
        Flagship,
        "Secret Purge Chamber",
        "Containment and Policy",
        "Clears four-cell tainted runs to model linear secret scrubbing and redaction gates.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0027-vaults.md",
        "crates/srx-telemetry/src/lib.rs",
        "security",
        "10.1109/proc.1975.9939",
        "Saltzer and Schroeder (1975)",
        [
            ("Four-cell clear", "Redact matched secret token"),
            ("Gravity drop", "Rescan after transform"),
            ("Sanitize pill", "Zero canary leak bytes")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx verify drill"
    ),
    rec!(
        "raid",
        Flagship,
        "Canyon Egress Corridor",
        "Transport and Air-Gap",
        "Navigates narrow channels with finite fuel depots to model bounded network sessions.",
        "P-08",
        "principles/offline.md",
        "specs/proto.md",
        "adr/0017-airgap.md",
        "crates/srx-remote/src/lib.rs",
        "transport",
        "10.17487/RFC9000",
        "QUIC RFC 9000",
        [
            ("Bank clamp", "Stay inside route allowlist"),
            ("Fuel depot", "Renew short-lived lease"),
            ("Bridge gate", "Verify peer identity")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx status"
    ),
    rec!(
        "lode",
        Flagship,
        "Vault Brick Run",
        "Worktree and Provenance",
        "Opens temporary diagonal pits to model scoped edit leases and locked gold vaults.",
        "P-05",
        "principles/provenance.md",
        "specs/kernel.md",
        "adr/0016-blobs.md",
        "crates/srx-store/src/lib.rs",
        "verification",
        "10.1145/3371109",
        "Stacked Borrows (2020)",
        [
            ("Pit dig", "Temporary scoped write lease"),
            ("Gold vault", "Signed artifact store"),
            ("Exit unlock", "All checks green")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "rover",
        Flagship,
        "Long-Run Soak Patrol",
        "Verification and Fuzzing",
        "Jumps craters and tracks twin hazards to model sustained soak and crash testing.",
        "P-06",
        "principles/empiricism.md",
        "specs/verify.md",
        "adr/0028-testing.md",
        "crates/srx-verify/src/lib.rs",
        "terminal",
        "10.48550/arxiv.2606.28480",
        "TUA-Bench (2026)",
        [
            ("Crater jump", "Recover from transient fault"),
            ("Boulder hazard", "Reject bad external input"),
            ("Twin cannon", "Parallel smoke probe")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify"
    ),
    rec!(
        "heli",
        Flagship,
        "Quarantine Rescue Lift",
        "Orchestration and Review",
        "Extracts hostages inside cabin capacity to model bounded incident-twin recovery.",
        "P-04",
        "principles/determinism.md",
        "specs/verify.md",
        "adr/0048-twin.md",
        "crates/srx-telemetry/src/lib.rs",
        "security",
        "10.48550/arxiv.2512.01295",
        "Agentic Security (2025)",
        [
            ("Cabin cap", "Enforce 4 KiB trace scrub"),
            ("Bunker crack", "Replay minimal reproducer"),
            ("Safe return", "Never fake green status")
        ],
        "/contain/",
        "Open Attack vs Contain",
        "srx reproduce"
    ),
    rec!(
        "lift",
        Flagship,
        "Compartment Floor Lift",
        "Containment and Policy",
        "Snaps elevator cars cleanly between isolated floors to model process compartments.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Floor snap", "Strict ring transition gate"),
            ("Shaft lock", "Zero cross-floor leakage"),
            ("Door vault", "Authorized artifact access")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "dive",
        Flagship,
        "Abyss Oxygen Airlock",
        "Containment and Policy",
        "Refills oxygen only at the surface gate while isolating hazards by depth band.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Surface refill", "Explicit airlock boundary"),
            ("Hull crew cap", "Bounded worker capacity"),
            ("Sonar pulse", "Fail-closed threat clearing")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "dome",
        Flagship,
        "Orbital Shield Ring Verification",
        "Containment and Policy",
        "Guards the central reactor behind 3 rotating concentric ring layers and deterministic sector hit tests.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Concentric rings", "Layered defense-in-depth rings"),
            ("Sector hit wrap", "Bounded modular angle indexing"),
            ("Cedar Lance", "Explicit audited breach override")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "fort",
        Flagship,
        "Fortress Altitude Gate Guard",
        "Containment and Policy",
        "Checks ship altitude against barrier gate windows while metering fuel budget.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Gate window", "Inclusive altitude bounds check"),
            ("Fuel budget", "Bounded resource consumption"),
            ("Cedar Phase", "Audited barrier override window")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill"
    ),
    rec!(
        "disc",
        Flagship,
        "Arena Boundary Reflection Guard",
        "Containment and Policy",
        "Reflects light-disc vectors off arena walls with saturating negation while timing parry windows.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Wall bounce", "Saturating velocity reflection"),
            ("Parry window", "Bounded counter-deflection gate"),
            ("Cedar Ricochet", "Audited multi-bank trajectory mode")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill",
    ),
    rec!(
        "chef",
        Flagship,
        "Ingredient Slab Cascade Guard",
        "Containment and Policy",
        "Triggers multi-floor slab cascades only when all segments are stepped under bounded pepper charges.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Slab trigger", "Complete segment count check"),
            ("Pepper cloud", "Bounded stun charge counter"),
            ("Cedar Pepper", "Global stun and layer cascade")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill",
    ),
    rec!(
        "serve",
        Flagship,
        "Parallel Counter Lane Guard",
        "Containment and Policy",
        "Steps bar counter indices with wrapping while rejecting empty or out-of-range lane states.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Counter shift", "Fail-closed wrapping lane index"),
            ("Mug catch", "Bounded return interception check"),
            ("Cedar Tap", "Lane knockback and auto-catch burst")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill",
    ),
    rec!(
        "rally",
        Flagship,
        "Circuit Fuel Smoke Guard",
        "Containment and Policy",
        "Spends smoke-screen fuel strictly within budget while tracking circuit flags and chaser stuns.",
        "P-02",
        "principles/confinement.md",
        "specs/sandbox.md",
        "adr/0034-rings.md",
        "crates/srx-sandbox/src/lib.rs",
        "security",
        "10.1145/3381052.3381315",
        "Containers and VMs (2020)",
        [
            ("Smoke spend", "Fail-closed zero and underflow guard"),
            ("Flag bonus", "Doubled score after special flag"),
            ("Cedar Smoke", "All chasers spun out, fuel paused")
        ],
        "/learn/studio/",
        "Open Proof Studio",
        "srx verify drill",
    ),
];

pub fn find_game_narrative(slug: &str) -> Option<&'static GameNarrativeRecord> {
    GAME_NARRATIVES.iter().find(|r| r.slug == slug)
}

fn strip_md_stem(path: &str) -> &str {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .trim_end_matches(".md")
}

pub fn render_game_brief(
    rec: &GameNarrativeRecord,
    href: &dyn Fn(&str) -> String,
    doc_prefix: &str,
    include_studio_cta: bool,
) -> String {
    let spec_slug = strip_md_stem(rec.spec_ref);
    let adr_slug = strip_md_stem(rec.adr_ref);
    let prin_slug = strip_md_stem(rec.principle_ref);
    let mut rows = String::new();
    for (mech, inv) in rec.mechanic_map {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>",
            html_escape(mech),
            html_escape(inv)
        ));
    }
    let cta_html = if include_studio_cta {
        format!(
            "<a class=\"btn\" href=\"{}\">{}</a> ",
            html_escape(&href(rec.studio_cta_href)),
            html_escape(rec.studio_cta_label)
        )
    } else {
        String::new()
    };
    format!(
        "<aside class=\"card game-brief\" aria-label=\"Engineering Brief\">\n\
<div class=\"eyebrow\">ENGINEERING BRIEF &middot; {} &middot; {} <span class=\"status-pill status-pill--info\">Interactive Concept Trainer &middot; Not a Runtime Benchmark</span></div>\n\
<h2>{}</h2>\n\
<p class=\"muted\">{}</p>\n\
<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr><th>Game Mechanic</th><th>Sharbh Invariant</th></tr></thead><tbody>{rows}</tbody></table></div>\n\
<p class=\"muted\"><strong>References:</strong> \
<a href=\"{}\">Spec ({spec_slug})</a> &middot; \
<a href=\"{}\">ADR ({adr_slug})</a> &middot; \
<a href=\"{}\">Principle {}</a> &middot; \
<a href=\"{}\">Research ({})</a> &middot; \
<a href=\"https://doi.org/{}\" rel=\"noopener noreferrer\" target=\"_blank\">{} (DOI)</a> &middot; \
<code>{}</code></p>\n\
<p class=\"btn-row\">{cta_html}<code>{}</code></p>\n\
</aside>\n",
        html_escape(rec.subsystem),
        html_escape(rec.principle_id),
        html_escape(rec.domain_title),
        html_escape(rec.summary),
        html_escape(&href(&format!("{doc_prefix}/specs/{spec_slug}/"))),
        html_escape(&href(&format!("{doc_prefix}/adr/{adr_slug}/"))),
        html_escape(&href(&format!("{doc_prefix}/principles/{prin_slug}/"))),
        html_escape(rec.principle_id),
        html_escape(&href(&format!(
            "{doc_prefix}/research/{}/",
            rec.research_domain
        ))),
        html_escape(rec.research_domain),
        html_escape(rec.paper_doi),
        html_escape(rec.paper_label),
        html_escape(rec.crate_anchor),
        html_escape(rec.cli_proof_cmd),
    )
}

pub fn validate_flagship_narratives(repo_root: &Path) -> Result<(), SiteError> {
    let catalog_path = repo_root.join("research/catalog.yaml");
    let catalog_lower =
        crate::read_regular_utf8_capped(&catalog_path, crate::MAX_SITE_TEXT_FILE_BYTES)?
            .to_ascii_lowercase();
    let mut seen = BTreeSet::new();
    let mut flagship_count = 0usize;
    let mut arcade_count = 0usize;
    for rec in GAME_NARRATIVES {
        if !seen.insert(rec.slug) {
            return Err(SiteError::InvalidManifest(format!(
                "duplicate game narrative slug '{}'",
                rec.slug
            )));
        }
        match rec.kind {
            GameKind::Flagship => flagship_count += 1,
            GameKind::Arcade => arcade_count += 1,
        }
        for rel in [
            rec.principle_ref,
            rec.spec_ref,
            rec.adr_ref,
            rec.crate_anchor,
        ] {
            if !repo_root.join(rel).is_file() {
                return Err(SiteError::InvalidManifest(format!(
                    "game narrative '{}' references missing file '{rel}'",
                    rec.slug
                )));
            }
        }
        let research_rel = format!("research/{}.md", rec.research_domain);
        if !repo_root.join(&research_rel).is_file() {
            return Err(SiteError::InvalidManifest(format!(
                "game narrative '{}' references missing research doc '{research_rel}'",
                rec.slug
            )));
        }
        if !catalog_lower.contains(&rec.paper_doi.trim().to_ascii_lowercase()) {
            return Err(SiteError::InvalidManifest(format!(
                "game narrative '{}' DOI '{}' not found in research/catalog.yaml",
                rec.slug, rec.paper_doi
            )));
        }
        if rec.domain_title.trim().is_empty()
            || rec.subsystem.trim().is_empty()
            || rec.summary.trim().is_empty()
            || rec.cli_proof_cmd.trim().is_empty()
            || rec
                .mechanic_map
                .iter()
                .any(|(m, i)| m.trim().is_empty() || i.trim().is_empty())
        {
            return Err(SiteError::InvalidManifest(format!(
                "game narrative '{}' contains empty required field",
                rec.slug
            )));
        }
    }
    if flagship_count != EXPECTED_FLAGSHIP_COUNT || arcade_count != EXPECTED_ARCADE_COUNT {
        return Err(SiteError::InvalidManifest(format!(
            "expected {EXPECTED_FLAGSHIP_COUNT} flagship and {EXPECTED_ARCADE_COUNT} arcade narratives, found {flagship_count} and {arcade_count}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| panic!("resolve repo root"))
    }

    #[test]
    fn all_46_game_narratives_validate_against_live_repo() {
        let res = validate_flagship_narratives(&repo_root());
        assert!(res.is_ok(), "validation failed: {:?}", res.err());
        assert_eq!(GAME_NARRATIVES.len(), 53);
    }

    #[test]
    fn render_game_brief_emits_verified_links_without_scripts() {
        let rec = find_game_narrative("metro").unwrap_or_else(|| panic!("missing metro"));
        let html = render_game_brief(rec, &|p| p.to_owned(), "/docs", true);
        assert!(html.contains("<aside class=\"card game-brief\""));
        assert!(html.contains("Interactive Concept Trainer"));
        assert!(html.contains("https://doi.org/"));
        assert!(html.contains("/docs/specs/sandbox/"));
        assert!(html.contains("/docs/adr/0007-sandbox/"));
        assert!(html.contains("/docs/principles/confinement/"));
        assert!(!html.contains("<script"));
    }

    #[cfg(unix)]
    #[test]
    fn hardening_validate_flagship_narratives_rejects_symlink_catalog() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-site-narratives-hardening-{}-{nanos}",
            std::process::id()
        ));
        let research = base.join("research");
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&research).is_ok());

        let target = base.join("real.yaml");
        assert!(std::fs::write(&target, "papers: []\n").is_ok());
        assert!(std::os::unix::fs::symlink(&target, research.join("catalog.yaml")).is_ok());
        assert!(matches!(
            validate_flagship_narratives(&base),
            Err(SiteError::SecurityViolation(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
    }
}
