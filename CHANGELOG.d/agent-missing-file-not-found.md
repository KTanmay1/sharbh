section: Fixed
* Report a missing file inside the workspace as `not found: <path>` from read_file, list_dir, grep, glob, edit_file, and apply_patch.
* Keep the escape message for a real traversal, an outward symlink, or an absolute path. Do not reveal whether a file outside the workspace exists.
