section: Fixed

* Show the real `srxd` failure reason when `srx daemon start` cannot start the daemon, instead of only a generic timeout message.
* Return at once when `srxd` exits during start, so the user does not wait the full startup timeout.
* Write each `srxd` boot fault as one scrubbed line to the bounded `srxd.log`, so secrets do not reach the terminal or the log.
