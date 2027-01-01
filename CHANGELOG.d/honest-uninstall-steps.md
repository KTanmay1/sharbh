section: Fixed
* `srx uninstall` says that it deletes nothing and gives the steps to remove the data. Before, `srx uninstall --dry-run` said that the command would remove the state directory, but the command never removed it.
