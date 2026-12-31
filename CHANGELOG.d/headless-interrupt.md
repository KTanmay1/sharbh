section: Fixed
* Stop the turn on Ctrl-C or SIGTERM in `srx -p`. The first signal asks `srxd` to stop the turn; a second quits at once. The one-shot exits 130 for SIGINT and 143 for SIGTERM, and the JSON status becomes `interrupted`. Before, a signal ended only the client, so the turn continued in `srxd` and still applied its edits.
