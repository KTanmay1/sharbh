section: Fixed
* Keep the replacement text as typed when the project-wide Replace All matches a mixed-case name, so `FooBar` to `bazQux` writes `bazQux` and not `Bazqux` (`FF-159`).
* Apply the visible preserve-case toggle to the project-wide Replace All, not only to the Replace All in one file.
