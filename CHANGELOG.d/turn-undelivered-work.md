section: Fixed
* Tell the user which files an agent turn wrote that `.gitignore` held back, so `git add` skipped them and the turn did not apply them. Earlier the turn said nothing about them. Only a file the agent wrote with a file tool is named: not a refused, failed, or deleted write, and not a build output.
* On an apply failure, name the saved Restore Point patch and a recovery that keeps the user's work: stage the patch's files with `git add`, then run `git apply --3way`. Earlier the failure text did not say where the patch was.
