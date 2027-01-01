section: Fixed
* `srx journal append` tries again when another terminal or editor changes the journal at the same time. Before, it stopped with a conflict and did not save the entry.
* `srx journal open` and `append` accept a journal of up to 2 MiB, the limit of `srxd` and the apps. Before, they refused more than 600 KiB.
