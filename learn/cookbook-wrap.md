---
diataxis: howto
scope: shipped_001
paths:
  - "Cargo.toml"
  - "crates/srx/src/main.rs"
symbols:
  - "srx"
  - "cargo xtask docs check"
diagnostics:
  - "STE-001"
---
# Cookbook: Check Health and Wrap Commands

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-27
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Use this cookbook to inspect local posture, run the offline proof, and wrap a command.
All steps run locally with stable Rust `1.92.0+`.

## Prerequisites

* Clone `sharbh` and install stable Rust `1.92.0+`.
* Verify your Rust toolchain first.

```sh verify=external
rustup --version
```

```sh verify=output
rustup 1.28.0
```

## Step 1: Check Local Runtime Health

Run `srx doctor` from source to inspect sandbox posture and config layers:

```sh verify=cmd
cargo run -p srx -- doctor
```

```sh verify=output
Sharbh Doctor v0.0.1
```

## Step 2: Run the Offline Containment Proof

Build the helper binaries `srx-proxy`, `srx-jail`, and `srx-oracle`:

```sh verify=external
cargo build -p srx-sandbox --features proxy,jail --bins
cargo build -p srx-oracle --bin srx-oracle
```

Execute `srx demo --json` to verify the four-layer security proof offline:

```sh verify=cmd
cargo run -p srx -- demo --json
```

```sh verify=output
# Exit code: 0 with structured JSON receipt
```

## Step 3: Wrap a Command Without Ambient Secrets

Use `srx wrap` with a tighten-only `.srx/policy.cedar` file to strip ambient secrets:

```sh verify=cmd
cargo run -p srx -- wrap -- cargo --version
```

```sh verify=output
# Exit code: 0 with ambient secrets stripped
```

## Step 4: Verify Docs and Reference Facts

Run offline doc checks, STE-100 checks, and `refcheck` before you commit:

```sh verify=cmd
cargo xtask docs check
```

```sh verify=output
OK: version=0.0.1
```
