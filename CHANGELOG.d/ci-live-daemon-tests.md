section: Fixed
* The `live-daemon-e2e` CI job now builds `srx-mcp`, which `srxd` starts for each MCP probe.
* Four `srxd` live tests now open `srx-audit.db` in read-only mode while the daemon holds the custody lock.
