section: Fixed
* Read the `srx-collab` manifest and the `srx-mobile` FFI source in `cargo xtask airgap check` through `read_regular_utf8_nofollow_capped`. The reads now apply Unix `O_NOFOLLOW | O_NONBLOCK`, an `fstat` device and inode recheck, and the shared `4 MiB` cap. A symbolic link at either path now fails closed instead of being followed.
