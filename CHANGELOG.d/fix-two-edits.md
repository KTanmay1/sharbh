section: Fixed
* `edit_file` now refuses a later edit in one model reply only when an earlier edit in that reply made its line stale: at or below a change in the number of lines, or the same line changed in place. The refusal returns fresh anchors around the line so the edit can be repeated. Safe edits in one reply, such as from bottom to top, still apply (#1761).
