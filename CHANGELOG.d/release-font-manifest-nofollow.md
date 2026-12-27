section: Fixed
* Read `brand/fonts/sharbh/MANIFEST.toml` through `read_regular_utf8_nofollow_capped` in the `srx-xtask` version consistency check. The read now applies Unix `O_NOFOLLOW | O_NONBLOCK`, an `fstat` device and inode recheck, and the `16 MiB` cap. A symbolic link at that path now fails closed instead of being followed.
