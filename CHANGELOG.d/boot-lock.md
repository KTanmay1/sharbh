section: Fixed

* Retry the `srxd-boot.lock` create for the macOS `open(O_CREAT)` ENOENT race so concurrent `srx` daemon starts no longer fail.
* Keep the lock symlink rejection, `0o600` mode, and `O_NOFOLLOW` checks unchanged, and retry only this one errno.
