section: Fixed
* `srx worktree remove` without `--force` does not delete a worktree with files when the workspace is not a Git repository. Before, the files were lost.
