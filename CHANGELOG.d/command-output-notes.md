section: Fixed
* The model learns when the output of `run_command` was cut at 64 KiB or is not UTF-8. Before, a cut output looked complete.
