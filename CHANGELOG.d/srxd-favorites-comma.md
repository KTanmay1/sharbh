section: Fixed
* `srxd` now keeps a favorite page name that contains a comma when the user deletes a page. Before, if the user deleted the page `2026`, `srxd` cut the favorite `Dec 31st, 2026` and left invalid TOML in `.srx/logseq.toml`. If the user deleted the page `Dec 31st, 2026`, its favorite stayed in the list.
