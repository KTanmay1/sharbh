section: Fixed
* A read-only chat turn no longer checks out a temporary Git worktree. The worktree appears only when the agent writes a file.
* The agent waits until Git finishes the turn worktree checkout before the first file mutation.
