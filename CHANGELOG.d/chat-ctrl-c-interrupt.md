section: Fixed
* Handle Ctrl-C in `srx chat`. The first press asks `srxd` to stop the turn and shows the result. A second press quits at once and says if `srxd` accepted the stop. Before, the first press closed `srx chat`, and the turn continued.
