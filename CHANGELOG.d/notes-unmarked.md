section: Fixed
* `srx notes list`, `status`, and `read` now explain an empty result in a folder that is not a marked notes vault. One line on stderr names the marker files and the folders that `srx` reads.
* `srx notes read` now gives a non-zero exit code when it does not find the page or block. Before, the exit code was `0`.
