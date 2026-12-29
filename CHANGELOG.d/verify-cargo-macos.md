section: Fixed
* On macOS, the quick check of a Cargo project now runs with the Rust toolchain of `rustup`, so `srx` applies a correct agent change. Before, the check failed and `srx` reported `Quick Check failed. Apply skipped.`
* The quick check now gets only the parts of the Cargo home that a build reads: `bin`, `registry`, `git`, and the configuration file.
