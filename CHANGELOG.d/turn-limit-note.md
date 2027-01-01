section: Fixed
* A turn that stops at a limit (steps, rounds, repeated tool error, spend, or breaker) says so, and `srx` exits with an error. Before, `srx` showed `The agent turn finished with empty text.` and exit code 0.
