section: Fixed
* Read the four parity-bridge ABI headers in `srx-xtask` through `read_regular_bytes_nofollow_capped`. The reads now apply Unix `O_NOFOLLOW | O_NONBLOCK`, an `fstat` device and inode recheck, and the shared `4 MiB` cap. A symbolic link or a header above `4 MiB` now fails closed instead of being read.
