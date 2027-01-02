section: Fixed
* `srx doctor` now opens the kernel database read-only and never migrates it; it prints an honest note for older, newer, or unreadable databases and lets `srxd` migrate at its next start. Refs #2170
