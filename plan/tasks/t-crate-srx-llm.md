<!-- srx:plan:meta -->
```toml
schema_version = 1
id = "01a293eb-ab38-71e0-b1c6-64ec5940d590"
key = "t-crate-srx-llm"
kind = "task"
title = "Implement bounded srx-llm router and quota tracker"
status = "blocked"
priority = "p0"
epic = "e-cp0c-selfhost"
depends_on = ["t-cp0b-sandbox-pty"]
labels = ["checkpoint-0c", "llm"]

[ext]
checkpoint = "0C"
crates = ["srx-llm"]
freeze = ["FF-031", "FF-038"]
milestone = "v0.0.x"
spec = "specs/agent.md"
```

# Implement bounded srx-llm router and quota tracker

## Status Evidence

The [quota and pool tests](../../crates/srx-llm/tests/quota_pool.rs) cover local accounting. The [router](../../crates/srx-llm/src/router.rs) requires a mandatory `SpendReservationSink` before every call. [ResourceLease](../../crates/srx-llm/src/guard.rs) and `VramLeaseGuard::admit_and_lease` enforce exclusive `ResourceLeaseBroker` slots, verified in [weight_lease_broker.rs](../../crates/srx-llm/tests/weight_lease_broker.rs). The desktop quota panel renders live `CMD_QUOTA_SUMMARY` and `CMD_USAGE_SUMMARY` telemetry gated by `show_byo_quota_telemetry`. Closed gaps: [#1473](https://github.com/Tantrh/sharbh/issues/1473), [#1479](https://github.com/Tantrh/sharbh/issues/1479), [#1483](https://github.com/Tantrh/sharbh/issues/1483), [#1555](https://github.com/Tantrh/sharbh/issues/1555), [#1561](https://github.com/Tantrh/sharbh/issues/1561).

Open gaps: [#1482](https://github.com/Tantrh/sharbh/issues/1482).

## Scope

Implement the pure-Rust quota tracker, fallback router, and CLI for `srx-llm`.

## Acceptance Criteria

* Satisfy linked specification invariants with fail-closed defaults.
* Pass the Cargo license allowlist and crate isolation checks.

## Extensive Verification Plan

* Add unit tests for core logic, boundary inputs, and error paths.
* Add integration tests for normal paths, idempotency, and security checks.
* Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace`.
