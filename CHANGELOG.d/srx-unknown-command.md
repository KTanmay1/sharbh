section: Fixed
* `srx` now stops with exit code 2 and an error for an unknown command, for example `srx doctr`, and suggests the nearest one. Before, it did nothing and exited with 0 (Refs #2139).
* To open a new file with a name such as `TODO`, write `srx ./TODO`.
