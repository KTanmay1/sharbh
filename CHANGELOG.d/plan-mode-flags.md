section: Fixed
* `srx -p --agent Plan` and `srx chat --mode plan` are read-only. Before, `srx -p` ignored `--agent` and `srx chat` ignored `--mode`, so both ran in Build mode and changed files.
* `srx` refuses `--mode` and `--agent` when they select different modes, and an unknown `--agent` in `srx -p`.
