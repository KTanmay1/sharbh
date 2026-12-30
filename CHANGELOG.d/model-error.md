section: Fixed
* `srx -p` now tells you why a model call failed: a refused key, a rate limit, a server error, no server at the address, or an answer that stopped early. It also gives exit code `1`, and `"status": "failed"` in the JSON output. Before, it said `The agent turn finished with empty text.` and gave exit code `0`.
