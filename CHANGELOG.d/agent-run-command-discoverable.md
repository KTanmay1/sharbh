section: Fixed
* List `run_command` in the `search_tools` catalog so a Build-mode model can discover it and run commands such as tests.
* Prune `run_command` in Plan and Explore modes; keep the frozen Zone-0 tool list, the approval gate, and the sandbox unchanged (Refs #2123).
