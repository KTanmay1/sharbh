section: Fixed
* Move the `AirgapExportReceipt` type and its `impl` block before the `proximity_tests` module in `srx-proto`, so `cargo clippy -p srx-proto --all-targets -- -D warnings` passes.
