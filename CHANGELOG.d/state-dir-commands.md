section: Fixed
* `srx --state-dir <dir>` before the command now works for `llm`, `wakeup`, `autopilot`, `dag`, `env`, `policy`, `plan`, `route`, `model`, and `web`. Before, these commands used the default directory. A `--state-dir` after the command still comes first.
