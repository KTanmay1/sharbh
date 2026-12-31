section: Fixed
* `srx --state-dir <dir> daemon start`, `status`, `stop`, and `reload` now use the given directory. Before, they used the default directory, so `stop` ended the wrong daemon. A `--state-dir` after the subcommand still comes first.
