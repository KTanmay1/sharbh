section: Fixed
* `srx plugin list` and `srx plugin tap list` now work while the daemon is running. Plugin list asks the daemon over the existing RPC, and tap list opens the kernel database read-only, so neither fights the daemon for the writer lock (#2164).
