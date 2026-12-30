section: Fixed

* Show only the daemon message when an RPC fails, not the raw `io failure: {...}` envelope.
* This affects `srx sessions` and other commands that print a plain error, including a refused undo.
