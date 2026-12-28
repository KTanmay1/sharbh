section: Fixed
* Remove the duplicate `allow-git` key from `deny.toml`. `cargo-deny` can read the file again, and the `supply-chain` CI job can run its checks.
