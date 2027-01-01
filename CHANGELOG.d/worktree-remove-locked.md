section: Fixed
* `srx worktree remove --force` keeps a worktree that the user locked, and names the command to unlock it. Before, it deleted the folder.
* `srx worktree remove` also removes the entry in Git when the folder is gone already.
