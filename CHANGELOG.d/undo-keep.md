section: Fixed
* An undo (`srx sessions revert --phase undo`) no longer destroys later edits. When you change a file after the agent turn, `srxd` refuses the undo, names the file, and changes nothing.
* An undo with no later edit works as before. After an upgrade, an undo of a turn from the earlier version is refused, because that turn has no record of its result.
